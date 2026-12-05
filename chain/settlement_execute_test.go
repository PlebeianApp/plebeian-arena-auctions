package main

// Validator-run settlement, record-free (ADR 0013): an outbid leg is refunded
// by the validators themselves, while the lot is still open, with no
// facilitator, no bidder browser and nothing written to the chain.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// testBlindSig is the mint's side of one swap output: C_ = k*B_ with a NUT-12 DLEQ.
type testBlindSig struct {
	ID     string `json:"id"`
	Amount int64  `json:"amount"`
	C_     string `json:"C_"`
	DLEQ   *struct {
		E string `json:"e"`
		S string `json:"s"`
	} `json:"dleq"`
}

func (m *testMint) blindSignOutput(t *testing.T, o SignOutput) testBlindSig {
	B, err := parsePub(o.B)
	if err != nil {
		t.Fatal(err)
	}
	var p btcec.ModNScalar
	p.SetByteSlice(randBytes(t))
	Cb := mul(&m.k, B)
	e32 := hashE(mulG(&p), mul(&p, B), m.A, Cb)
	var e, s btcec.ModNScalar
	e.SetBytes(&e32)
	s.Mul2(&e, &m.k).Add(&p)
	bs := testBlindSig{ID: o.ID, Amount: o.Amount, C_: hex.EncodeToString(Cb.SerializeCompressed())}
	bs.DLEQ = &struct {
		E string `json:"e"`
		S string `json:"s"`
	}{scalarHex(&e), scalarHex(&s)}
	return bs
}

// fakeArenaMint is a minimal NUT-03/07/09 mint over testMint.
type fakeArenaMint struct {
	t        *testing.T
	m        *testMint
	mu       sync.Mutex
	spent    map[string]bool
	signed   map[string]testBlindSig
	swaps    int
	witness  string
	refuseAs int
	delay    time.Duration
}

func newFakeArenaMint(t *testing.T, m *testMint) (*fakeArenaMint, *httptest.Server) {
	f := &fakeArenaMint{t: t, m: m, spent: map[string]bool{}, signed: map[string]testBlindSig{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeArenaMint) serve(w http.ResponseWriter, r *http.Request) {
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-r.Context().Done():
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/v1/swap":
		var req struct {
			Inputs []struct {
				Secret  string `json:"secret"`
				Witness string `json:"witness"`
			} `json:"inputs"`
			Outputs []SignOutput `json:"outputs"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		f.swaps++
		if f.refuseAs != 0 {
			w.WriteHeader(f.refuseAs)
			w.Write([]byte(`{"detail":"refused"}`))
			return
		}
		for _, in := range req.Inputs {
			if f.spent[in.Secret] {
				w.WriteHeader(400)
				w.Write([]byte(`{"detail":"Token already spent."}`))
				return
			}
		}
		if len(req.Inputs) > 0 {
			f.witness = req.Inputs[0].Witness
		}
		var sigs []testBlindSig
		for _, o := range req.Outputs {
			bs := f.m.blindSignOutput(f.t, o)
			f.signed[o.B] = bs
			sigs = append(sigs, bs)
		}
		for _, in := range req.Inputs {
			f.spent[in.Secret] = true
		}
		json.NewEncoder(w).Encode(map[string]any{"signatures": sigs})
	case "/v1/checkstate":
		var req struct {
			Ys []string `json:"Ys"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		state := "UNSPENT"
		if len(f.spent) > 0 {
			state = "SPENT"
		}
		var states []map[string]string
		for range req.Ys {
			states = append(states, map[string]string{"state": state})
		}
		json.NewEncoder(w).Encode(map[string]any{"states": states})
	case "/v1/restore":
		var req struct {
			Outputs []SignOutput `json:"outputs"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var outs []SignOutput
		var sigs []testBlindSig
		for _, o := range req.Outputs {
			if bs, ok := f.signed[o.B]; ok {
				outs = append(outs, o)
				sigs = append(sigs, bs)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"outputs": outs, "signatures": sigs})
	default:
		http.NotFound(w, r)
	}
}

func committeeSigFor(t *testing.T, a *App, bid *Bid) string {
	t.Helper()
	_, outs, err := a.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}
	return groupSign(t, sigAllMessage(bid.Proofs, outs))
}

// TestValidatorRefundsAnOutbidLegWhileTheLotIsOpen: the executor swaps the
// outbid escrow with the 2-of-2 witness and the outputs unblind.
func TestValidatorRefundsAnOutbidLegWhileTheLotIsOpen(t *testing.T) {
	a, m, _, ev1 := dueRefundApp(t)
	mint, mintSrv := newFakeArenaMint(t, m)
	a.st.Params.MintURL = mintSrv.URL
	bid := a.st.Bids[ev1.ID]
	sig := committeeSigFor(t, a, bid)
	tmpl, _ := sigAllTemplateNamed(bid.OutcomeTemplates, "refund")

	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", sig); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if mint.swaps != 1 {
		t.Fatalf("mint swaps = %d, want 1", mint.swaps)
	}
	var wit struct {
		Signatures []string `json:"signatures"`
	}
	if json.Unmarshal([]byte(mint.witness), &wit) != nil || len(wit.Signatures) != 2 ||
		wit.Signatures[0] != tmpl.BidderSignature || wit.Signatures[1] != sig {
		t.Fatalf("witness must carry the bidder's then the committee's signature, got %s", mint.witness)
	}
}

// TestASwapSomeoneElseAlreadyDidIsSuccess: spent, then restore of the
// committed outputs, counts as done.
func TestASwapSomeoneElseAlreadyDidIsSuccess(t *testing.T) {
	a, m, _, ev1 := dueRefundApp(t)
	_, mintSrv := newFakeArenaMint(t, m)
	a.st.Params.MintURL = mintSrv.URL
	bid := a.st.Bids[ev1.ID]
	sig := committeeSigFor(t, a, bid)
	x := newMintExecutor()
	if err := x.Execute(context.Background(), a.st, bid, "refund", sig); err != nil {
		t.Fatal(err)
	}
	if err := x.Execute(context.Background(), a.st, bid, "refund", sig); err != nil {
		t.Fatalf("second executor must recover through restore: %v", err)
	}
}

// TestARefusedSwapIsAnError: a mint that refuses moves nothing.
func TestARefusedSwapIsAnError(t *testing.T) {
	a, m, _, ev1 := dueRefundApp(t)
	mint, mintSrv := newFakeArenaMint(t, m)
	mint.refuseAs = 500
	a.st.Params.MintURL = mintSrv.URL
	bid := a.st.Bids[ev1.ID]
	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", committeeSigFor(t, a, bid)); err == nil {
		t.Fatal("a refused swap must be an error")
	}
}

// TestTheMintClientRefusesRedirects: a mint that answers with a redirect is a
// refusal; the redirect target is never contacted.
func TestTheMintClientRefusesRedirects(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)
	a.st.Params.MintURL = redirector.URL
	bid := a.st.Bids[ev1.ID]
	if err := newMintExecutor().Execute(context.Background(), a.st, bid, "refund", committeeSigFor(t, a, bid)); err == nil {
		t.Fatal("a redirect must be treated as a refusal")
	}
	if hit {
		t.Fatal("the redirect target must never be contacted")
	}
}

// TestASlowMintIsBoundedByTheMoveDeadline: a mint that hangs costs one move
// its deadline, not the pass.
func TestASlowMintIsBoundedByTheMoveDeadline(t *testing.T) {
	a, m, _, ev1 := dueRefundApp(t)
	mint, mintSrv := newFakeArenaMint(t, m)
	mint.delay = 5 * time.Second
	a.st.Params.MintURL = mintSrv.URL
	bid := a.st.Bids[ev1.ID]
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := newMintExecutor().Execute(ctx, a.st, bid, "refund", committeeSigFor(t, a, bid)); err == nil {
		t.Fatal("a hung mint must fail the move")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the move deadline was not honoured: took %v", took)
	}
}

// ---------------------------------------------------------------------------
// The pass: rank, failover, locktime, panic, journal

type recordingExecutor struct {
	mu     sync.Mutex
	calls  []string
	spent  bool
	status escrowStatus
	checks int
	panic  bool
	err    error
}

func (r *recordingExecutor) Execute(ctx context.Context, st *State, bid *Bid, outcome, sig string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.panic {
		panic("mint answer broke the parser")
	}
	r.calls = append(r.calls, bid.ID+"|"+outcome)
	return r.err
}

func (r *recordingExecutor) Check(ctx context.Context, st *State, bid *Bid, outcome string) (escrowStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks++
	if r.status != escrowUnspent {
		return r.status, nil
	}
	if r.spent {
		return escrowCompleted, nil
	}
	return escrowUnspent, nil
}

// passFor builds a validator's settlement state with inline mint jobs.
func passFor(ex settlementExecutor, j *settlementJournal) *signerState {
	s := newSignerState()
	s.x = newExecState(ex, j)
	s.x.dispatch = func(f func()) { f() }
	s.now = func() int64 { return tNow + 2 }
	s.passed = true // a running node; restart tests clear it
	return s
}

func twoValidators(t *testing.T) (k0, k1 string, vs []ValidatorKey) {
	k0, k1 = newBidder(t).pub, newBidder(t).pub
	if strings.ToLower(k1) < strings.ToLower(k0) {
		k0, k1 = k1, k0
	}
	return k0, k1, []ValidatorKey{{Pubkey: k1}, {Pubkey: k0}}
}

// TestTheFirstRankExecutesAtOnceAndABackupFailsOver.
func TestTheFirstRankExecutesAtOnceAndABackupFailsOver(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, k1, vs := twoValidators(t)
	bid := a.st.Bids[ev1.ID]
	key := ev1.ID + "|refund"
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, bid)}}

	ex0 := &recordingExecutor{}
	first := passFor(ex0, nil)
	settlementTick(a, pub, signer, vs, k0, first)
	if len(ex0.calls) != 1 || ex0.calls[0] != key {
		t.Fatalf("rank 0 must execute on its first tick, calls = %v", ex0.calls)
	}
	if !first.x.isDone(key) {
		t.Fatal("rank 0 must record the move done")
	}
	// Done is done: a later tick does not sign or execute again.
	settlementTick(a, pub, signer, vs, k0, first)
	if signer.calls != 1 || len(ex0.calls) != 1 {
		t.Fatalf("a done move was repeated: signer %d, exec %v", signer.calls, ex0.calls)
	}

	// Rank 1 with rank 0 dead (escrow still unspent).
	ex1 := &recordingExecutor{}
	second := passFor(ex1, nil)
	settlementTick(a, pub, signer, vs, k1, second)
	if len(ex1.calls) != 0 || ex1.checks != 0 {
		t.Fatal("rank 1 must wait before failing over")
	}
	second.now = func() int64 { return tNow + 2 + settlementFailoverSec }
	settlementTick(a, pub, signer, vs, k1, second) // checks the mint: unspent
	settlementTick(a, pub, signer, vs, k1, second) // signs and executes
	if ex1.checks != 1 || len(ex1.calls) != 1 {
		t.Fatalf("rank 1 must fail over after %ds: checks %d, calls %v", settlementFailoverSec, ex1.checks, ex1.calls)
	}
}

// TestABackupSkipsAMoveTheMintShowsCompleted: a healthy first rank costs
// the backups one checkstate, no FROST round and no swap.
func TestABackupSkipsAMoveTheMintShowsCompleted(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	_, k1, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{spent: true}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k1, s) // starts the failover clock
	s.now = func() int64 { return tNow + 2 + settlementFailoverSec }
	settlementTick(a, pub, signer, vs, k1, s)
	settlementTick(a, pub, signer, vs, k1, s)
	if ex.checks != 1 || signer.calls != 0 || len(ex.calls) != 0 || !s.x.isDone(ev1.ID+"|refund") {
		t.Fatalf("a spent escrow must be done with no round and no swap: signer %d, exec %v", signer.calls, ex.calls)
	}
}

// TestNoSwapStartsTooCloseToTheLocktime: the validator never races the
// bidder's own last-resort refund.
func TestNoSwapStartsTooCloseToTheLocktime(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	bid := a.st.Bids[ev1.ID]
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, bid)}}
	ex := &recordingExecutor{}
	s := passFor(ex, nil)
	s.now = func() int64 { return bid.Locktime - settlementLocktimeMarginSec }
	settlementTick(a, pub, signer, vs, k0, s)
	if signer.calls != 0 || len(ex.calls) != 0 {
		t.Fatalf("no round and no swap inside the locktime margin: signer %d, exec %v", signer.calls, ex.calls)
	}
}

// TestAPanicInTheExecutorIsRecoveredAndBackedOff.
func TestAPanicInTheExecutorIsRecoveredAndBackedOff(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{panic: true}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k0, s) // must not panic
	key := ev1.ID + "|refund"
	if s.x.isDone(key) || s.x.ready(key, tNow+2) {
		t.Fatal("a panicked move must be backed off, not done and not retried at once")
	}
}

// TestAFailedExecutionIsRetriedWithoutANewRound: the signature is kept, so a
// mint outage costs retries at the mint, not FROST rounds.
func TestAFailedExecutionIsRetriedWithoutANewRound(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{err: errors.New("mint down")}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k0, s)
	ex.err = nil
	s.now = func() int64 { return tNow + 2 + signerRetryInSec(1) }
	settlementTick(a, pub, signer, vs, k0, s)
	if signer.calls != 1 || len(ex.calls) != 2 || !s.x.isDone(ev1.ID+"|refund") {
		t.Fatalf("retry must reuse the signature: signer %d, exec %v", signer.calls, ex.calls)
	}
}

// TestTheJournalSurvivesARestart: a completed move is not signed again after
// a restart (the local record ADR 0012 names; nothing on chain).
func TestTheJournalSurvivesARestart(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	path := filepath.Join(t.TempDir(), "settlement-journal.jsonl")

	settlementTick(a, pub, signer, vs, k0, passFor(&recordingExecutor{}, openSettlementJournal(path)))
	if signer.calls != 1 {
		t.Fatalf("signer calls = %d, want 1", signer.calls)
	}
	restarted := passFor(&recordingExecutor{}, openSettlementJournal(path))
	settlementTick(a, pub, signer, vs, k0, restarted)
	if signer.calls != 1 {
		t.Fatal("a journalled move must not be signed again after a restart")
	}
}

func TestSettlementRank(t *testing.T) {
	k0, k1, vs := twoValidators(t)
	if settlementRank(vs, k0) != 0 || settlementRank(vs, k1) != 1 || settlementRank(vs, "not-a-validator") != -1 {
		t.Fatal("rank must follow sorted pubkeys, -1 for a non-validator")
	}
}

// ---------------------------------------------------------------------------
// SPENT is not paid (the committed outputs must restore), and the operator
// surface

// TestSpentIntoOtherOutputsIsNotCompleted: an escrow the mint shows SPENT but
// whose committed outputs it never signed is unresolved, not paid.
func TestSpentIntoOtherOutputsIsNotCompleted(t *testing.T) {
	a, m, _, ev1 := dueRefundApp(t)
	mint, mintSrv := newFakeArenaMint(t, m)
	a.st.Params.MintURL = mintSrv.URL
	bid := a.st.Bids[ev1.ID]
	x := newMintExecutor()
	if got, err := x.Check(context.Background(), a.st, bid, "refund"); err != nil || got != escrowUnspent {
		t.Fatalf("fresh escrow: status %v, err %v; want unspent", got, err)
	}
	// Someone spent the escrow into outputs that are not the committed ones.
	mint.mu.Lock()
	for _, p := range bid.Proofs {
		mint.spent[p.Secret] = true
	}
	mint.mu.Unlock()
	if got, err := x.Check(context.Background(), a.st, bid, "refund"); err != nil || got != escrowElsewhere {
		t.Fatalf("spent elsewhere: status %v, err %v; want elsewhere", got, err)
	}
	err := x.Execute(context.Background(), a.st, bid, "refund", committeeSigFor(t, a, bid))
	if !errors.Is(err, errUnresolved) {
		t.Fatalf("execute over a foreign spend must be unresolved, got %v", err)
	}
}

// TestSpentIntoTheCommittedOutputsIsCompleted: the same check passes once
// the committed outputs restore with a valid DLEQ.
func TestSpentIntoTheCommittedOutputsIsCompleted(t *testing.T) {
	a, m, _, ev1 := dueRefundApp(t)
	_, mintSrv := newFakeArenaMint(t, m)
	a.st.Params.MintURL = mintSrv.URL
	bid := a.st.Bids[ev1.ID]
	x := newMintExecutor()
	if err := x.Execute(context.Background(), a.st, bid, "refund", committeeSigFor(t, a, bid)); err != nil {
		t.Fatal(err)
	}
	if got, err := x.Check(context.Background(), a.st, bid, "refund"); err != nil || got != escrowCompleted {
		t.Fatalf("status %v, err %v; want completed", got, err)
	}
}

// TestABackupReportsAForeignSpendAsUnresolved: no round, no swap, never
// counted as paid, and visible on /status.
func TestABackupReportsAForeignSpendAsUnresolved(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	_, k1, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{status: escrowElsewhere}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k1, s)
	s.now = func() int64 { return tNow + 2 + settlementFailoverSec }
	settlementTick(a, pub, signer, vs, k1, s)
	settlementTick(a, pub, signer, vs, k1, s)
	key := ev1.ID + "|refund"
	if signer.calls != 0 || len(ex.calls) != 0 {
		t.Fatalf("a foreign spend needs no round and no swap: signer %d, exec %v", signer.calls, ex.calls)
	}
	snap := s.x.snapshot()
	if snap["unresolved"] != int64(1) || snap["completedElsewhere"] != int64(0) {
		t.Fatalf("status = %v, want one unresolved and none completed", snap)
	}
	if l := snap["unresolvedMoves"].([]string); len(l) != 1 || l[0] != key {
		t.Fatalf("unresolved list = %v, want [%s]", l, key)
	}
}

// TestAnUnresolvedSwapIsNotRetried: the mint answered, so the move stops.
func TestAnUnresolvedSwapIsNotRetried(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{err: fmt.Errorf("%w: test", errUnresolved)}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k0, s)
	s.now = func() int64 { return tNow + 2 + signerRetryInSec(5) }
	settlementTick(a, pub, signer, vs, k0, s)
	snap := s.x.snapshot()
	if len(ex.calls) != 1 || snap["unresolved"] != int64(1) || snap["failed"] != int64(0) || snap["signed"] != int64(1) {
		t.Fatalf("calls %v, status %v", ex.calls, snap)
	}
}

// TestAMoveLeavingTheWindowUnfinishedIsCounted: the 7-day drop is no longer
// silent.
func TestAMoveLeavingTheWindowUnfinishedIsCounted(t *testing.T) {
	a, _, id, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{err: errors.New("mint down")}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k0, s)
	if s.x.snapshot()["failed"] != int64(1) {
		t.Fatal("the failed attempt must be counted")
	}
	// The lot closed more than the window ago: the move drops out of /due.
	_, _, _, raw := a.committedSnapshot()
	st := newState()
	if err := json.Unmarshal(raw, st); err != nil {
		t.Fatal(err)
	}
	later := tNow + 2 + settleWindowSec + 100
	st.Auctions[id].Status, st.Auctions[id].ClosedAt = "closed", tNow+2
	b, _ := json.Marshal(st)
	a.mu.Lock()
	a.committed = b
	a.mu.Unlock()
	s.now = func() int64 { return later }
	settlementTick(a, pub, signer, vs, k0, s)
	if got := s.x.snapshot()["expired"]; got != int64(1) {
		t.Fatalf("expired = %v, want 1", got)
	}
	if s.firstDue[ev1.ID+"|refund"] != 0 {
		t.Fatal("an expired move must still be forgotten")
	}
}

// ---------------------------------------------------------------------------
// v0.6.2 follow-ups: failover offset, pending swaps, the deadline clock,
// journal durability, /status

// TestTheFailoverOffsetCoversASlowMintCall: a backup never starts while the
// rank above it can still be inside one mint call.
func TestTheFailoverOffsetCoversASlowMintCall(t *testing.T) {
	if time.Duration(settlementFailoverSec)*time.Second <= newMintExecutor().hc.Timeout {
		t.Fatalf("failover %ds must exceed the mint call timeout %v", settlementFailoverSec, newMintExecutor().hc.Timeout)
	}
}

// pendingExecutor reports a swap in flight at the mint.
type pendingExecutor struct{ recordingExecutor }

func (p *pendingExecutor) Check(ctx context.Context, st *State, bid *Bid, outcome string) (escrowStatus, error) {
	p.mu.Lock()
	p.checks++
	p.mu.Unlock()
	return escrowUnspent, errMintPending
}

// TestAPendingEscrowIsWaitedOnNotFailed: PENDING means someone's swap is in
// flight; the backup neither signs nor counts a failure, and looks again
// one failover step later.
func TestAPendingEscrowIsWaitedOnNotFailed(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	_, k1, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &pendingExecutor{}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k1, s)
	at := tNow + 2 + settlementFailoverSec
	s.now = func() int64 { return at }
	settlementTick(a, pub, signer, vs, k1, s)
	settlementTick(a, pub, signer, vs, k1, s)
	key := ev1.ID + "|refund"
	if ex.checks != 1 || signer.calls != 0 || s.x.isCleared(key) || s.x.isDone(key) {
		t.Fatalf("pending must hold the backup: checks %d, signer %d", ex.checks, signer.calls)
	}
	if got := s.x.snapshot()["failed"]; got != int64(0) {
		t.Fatalf("pending is not a failure, failed = %v", got)
	}
	if s.x.ready(key, at+settlementFailoverSec-1) || !s.x.ready(key, at+settlementFailoverSec) {
		t.Fatal("pending must be re-checked exactly one failover step later")
	}
}

// TestTheMintsPendingStateIsReported: NUT-07 PENDING surfaces as
// errMintPending, not as unspent.
func TestTheMintsPendingStateIsReported(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"states": []map[string]string{{"state": "PENDING"}}})
	}))
	t.Cleanup(srv.Close)
	a.st.Params.MintURL = srv.URL
	if _, err := newMintExecutor().Check(context.Background(), a.st, a.st.Bids[ev1.ID], "refund"); !errors.Is(err, errMintPending) {
		t.Fatalf("err = %v, want errMintPending", err)
	}
}

// TestTheDeadlineClockIsTheMostPessimistic.
func TestTheDeadlineClockIsTheMostPessimistic(t *testing.T) {
	for _, c := range []struct{ local, block, skew, want int64 }{
		{100, 90, 0, 100},   // local ahead
		{100, 130, 0, 130},  // block time ahead of a slow local clock
		{100, 90, 45, 145},  // the mint's clock ahead
		{100, 90, -30, 100}, // a mint behind never extends the deadline
	} {
		if got := settlementDeadlineNow(c.local, c.block, c.skew); got != c.want {
			t.Fatalf("settlementDeadlineNow(%d,%d,%d) = %d, want %d", c.local, c.block, c.skew, got, c.want)
		}
	}
}

// TestTheMintClockIsReadFromItsDateHeader.
func TestTheMintClockIsReadFromItsDateHeader(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(120*time.Second).UTC().Format(http.TimeFormat))
		json.NewEncoder(w).Encode(map[string]any{"states": []map[string]string{{"state": "UNSPENT"}}})
	}))
	t.Cleanup(srv.Close)
	a.st.Params.MintURL = srv.URL
	x := newMintExecutor()
	if _, seen := x.ClockSkew(); seen {
		t.Fatal("no skew before any answer")
	}
	if _, err := x.Check(context.Background(), a.st, a.st.Bids[ev1.ID], "refund"); err != nil {
		t.Fatal(err)
	}
	if s, seen := x.ClockSkew(); !seen || s < 118 || s > 122 {
		t.Fatalf("skew = %d (seen %v), want about 120", s, seen)
	}
}

// skewedExecutor is a mint whose clock runs ahead of ours.
type skewedExecutor struct {
	recordingExecutor
	skew int64
}

func (s *skewedExecutor) ClockSkew() (int64, bool) { return s.skew, true }

// TestAMintClockAheadStopsASwapTheLocalClockWouldStart.
func TestAMintClockAheadStopsASwapTheLocalClockWouldStart(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	bid := a.st.Bids[ev1.ID]
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, bid)}}
	// By the local clock there is room; by the mint's there is not.
	local := bid.Locktime - int64(settlementExecDeadline/time.Second) - settlementLocktimeMarginSec - 10
	if !executionDeadlineOK(bid, local) {
		t.Fatal("setup: the local clock must allow the swap")
	}
	ex := &skewedExecutor{skew: 60}
	s := passFor(ex, nil)
	s.now = func() int64 { return local }
	settlementTick(a, pub, signer, vs, k0, s)
	if signer.calls != 0 || len(ex.calls) != 0 || s.x.snapshot()["pastLocktime"] != int64(1) {
		t.Fatalf("the mint's clock must win: signer %d, exec %v", signer.calls, ex.calls)
	}
}

// TestStatusShowsRankAgeAndLastError.
func TestStatusShowsRankAgeAndLastError(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}
	ex := &recordingExecutor{err: errors.New("mint down")}
	s := passFor(ex, nil)
	settlementTick(a, pub, signer, vs, k0, s)
	s.now = func() int64 { return tNow + 2 + 40 }
	settlementTick(a, pub, signer, vs, k0, s)
	snap := s.x.snapshot()
	if snap["rank"] != 0 || snap["oldestDueAgeSec"] != int64(40) {
		t.Fatalf("rank %v, oldest %v; want 0 and 40", snap["rank"], snap["oldestDueAgeSec"])
	}
	if e, _ := snap["lastError"].(string); !strings.Contains(e, "mint down") {
		t.Fatalf("lastError = %q", e)
	}
	ex.err = nil
	s.now = func() int64 { return tNow + 2 + 40 + signerRetryInSec(2) }
	settlementTick(a, pub, signer, vs, k0, s)
	snap = s.x.snapshot()
	if snap["executed"] != int64(1) || snap["lastExecutedAt"] == int64(0) || snap["oldestDueAgeSec"] != int64(0) {
		t.Fatalf("after success: %v", snap)
	}
}

// TestARestartedFirstRankChecksTheMintBeforeSigning: moves already due when
// the node starts may have been carried out while it was down, so rank 0
// asks the mint first instead of running a FROST round for each.
func TestARestartedFirstRankChecksTheMintBeforeSigning(t *testing.T) {
	a, _, _, ev1 := dueRefundApp(t)
	pub := newTestPublisher(t, a, &recordingRelay{}, StateCommitEvery, 0, func() int64 { return tNow + 2 })
	k0, _, vs := twoValidators(t)
	signer := &fakeCommitteeSigner{code: 200, res: releaseResult{Signature: committeeSigFor(t, a, a.st.Bids[ev1.ID])}}

	done := &recordingExecutor{spent: true}
	s := passFor(done, nil)
	s.passed = false // just started
	settlementTick(a, pub, signer, vs, k0, s)
	settlementTick(a, pub, signer, vs, k0, s)
	if done.checks != 1 || signer.calls != 0 || len(done.calls) != 0 || !s.x.isDone(ev1.ID+"|refund") {
		t.Fatalf("an inherited, completed move needs one check and no round: checks %d, signer %d", done.checks, signer.calls)
	}

	// Still unspent: one check, then rank 0 signs and executes as usual.
	open := &recordingExecutor{}
	s = passFor(open, nil)
	s.passed = false
	settlementTick(a, pub, signer, vs, k0, s)
	settlementTick(a, pub, signer, vs, k0, s)
	if open.checks != 1 || signer.calls != 1 || len(open.calls) != 1 {
		t.Fatalf("an inherited, unspent move must still be carried out: checks %d, signer %d, exec %v", open.checks, signer.calls, open.calls)
	}
}

// TestTheJournalIsCompactedOnLoad: entries older than the window are dropped
// from the file, not only from memory.
func TestTheJournalIsCompactedOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settlement-journal.jsonl")
	old, _ := json.Marshal(journalEntry{Time: time.Now().Unix() - settleWindowSec - 10, Bid: "old", Outcome: "refund", How: "executed"})
	recent, _ := json.Marshal(journalEntry{Time: time.Now().Unix(), Bid: "new", Outcome: "refund", How: "executed"})
	if err := os.WriteFile(path, []byte(string(old)+"\n"+string(recent)+"\nnot json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := openSettlementJournal(path).load()
	if len(got) != 1 || got["new|refund"] != "executed" {
		t.Fatalf("load = %v", got)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "old") || strings.Contains(string(b), "not json") || !strings.Contains(string(b), "new") {
		t.Fatalf("journal not compacted: %q", b)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("the temporary file must not be left behind")
	}
}
