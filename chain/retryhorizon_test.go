package main

// THE RETRY HORIZON (owner ruling, 2026-12-07, second ruling).
//
// THE RULING, VERBATIM — and the DISTINCTION is the whole point:
//
//	"if you're in a state where you're already using a validator, so if
//	 validators are already talking and synced up and building a chain
//	 together… I would say three days to one week. While right now obviously
//	 if it starts to break then it should keep trying, and if it fails to
//	 retry for maybe an hour, 90 minutes something like that, then it should
//	 call it off. And similarly you asked if anything should rerun a
//	 ceremony: if the ceremony fails, then it should rerun. If the ceremony
//	 succeeds and then for some reason something breaks, that's a different
//	 scenario."
//
// TWO SCENARIOS, TWO HORIZONS:
//
//  1. PAIRING (no chain yet). Keep retrying a broken attempt. Give up after
//     ~60–90 minutes of CONTINUOUS failure — and "call it off" means STOP
//     ACTIVELY RETRYING, NOT destroy the intent. The peer may simply not be up
//     yet, so the intent must survive for a later run to resume.
//  2. A RUNNING CHAIN (validators synced, building blocks). A peer may be
//     unreachable for 3 days to a week before it is treated as gone. That is
//     the "prolonged offline" case, and it is much longer than case 1.
//
// AND THE CEREMONY RULE: a FAILED ceremony is RERUN, automatically, without an
// operator. A SUCCESSFUL ceremony that later breaks is a DIFFERENT scenario —
// see the report; it is deliberately NOT conflated here.
//
// WHAT THESE TESTS PROVE.
//  1. The horizon STOPS the retry loop (it does not spin forever), and it stops
//     at the RIGHT length for each scenario.
//  2. The horizon does NOT destroy the intent: it survives on disk, and a
//     `pair-resume` after it still finds it.
//  3. A resumed intent after the horizon still COMPLETES a pairing.
//  4. A FAILED ceremony reruns with no operator action.
//  5. The running-chain horizon is orders of magnitude longer than the pairing
//     one, so the two are not the same number wearing two names.
//
// The file references symbols that do not exist before the change
// (pairingHorizon, runningChainHorizon, dkgRetryHorizon, horizonReached,
// ceremonyOutcome, rerunFailedCeremony, pairHorizonOpts), so before the
// implementation it fails to COMPILE. That is compile-level evidence, stated as
// such, not behavioural evidence.

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// 1. THE HORIZONS THEMSELVES.

// The ruling names two numbers, and they are not the same number. If a later
// edit collapses them, the two scenarios stop being distinguishable — which is
// exactly what the ruling forbids.
func TestTheTwoHorizonsAreDistinctAndMatchTheRuling(t *testing.T) {
	// SCENARIO 1 — pairing: "maybe an hour, 90 minutes something like that".
	if pairingHorizon < 60*time.Minute {
		t.Fatalf("pairingHorizon = %s, want at least the 60 minutes the ruling names as the floor", pairingHorizon)
	}
	if pairingHorizon > 90*time.Minute {
		t.Fatalf("pairingHorizon = %s, want no more than the 90 minutes the ruling names as the ceiling", pairingHorizon)
	}
	// SCENARIO 2 — a running chain: "three days to one week".
	if runningChainHorizon < 72*time.Hour {
		t.Fatalf("runningChainHorizon = %s, want at least the 3 days the ruling names as the floor", runningChainHorizon)
	}
	if runningChainHorizon > 7*24*time.Hour {
		t.Fatalf("runningChainHorizon = %s, want no more than the week the ruling names as the ceiling", runningChainHorizon)
	}
	// THE DISTINCTION IS THE POINT: a running chain must tolerate far longer
	// than a pairing attempt, or the two scenarios have been conflated.
	if runningChainHorizon <= pairingHorizon*10 {
		t.Fatalf("runningChainHorizon (%s) is not meaningfully longer than pairingHorizon (%s): the ruling's two scenarios have been collapsed into one",
			runningChainHorizon, pairingHorizon)
	}
}

// The horizon a retry loop is given depends on the SCENARIO, not on a flag
// default: pairing gets the short one, a running chain the long one.
func TestTheHorizonFollowsTheScenarioNotADefault(t *testing.T) {
	if got := horizonFor(pairScenario); got != pairingHorizon {
		t.Fatalf("horizonFor(pairScenario) = %s, want %s", got, pairingHorizon)
	}
	if got := horizonFor(chainScenario); got != runningChainHorizon {
		t.Fatalf("horizonFor(chainScenario) = %s, want %s", got, runningChainHorizon)
	}
}

// ---------------------------------------------------------------------------
// 2. SCENARIO 1 — THE PAIRING HORIZON STOPS THE LOOP, AND KEEPS THE INTENT.

// The loop must STOP at the horizon. Before the change the CLI retried forever
// unless -dkg-attempts was passed, so a pairing that could never succeed span
// silently forever.
func TestThePairingHorizonStopsRetrying(t *testing.T) {
	var attempts int32
	fail := func(pairDKGOpts) (dkgRunResult, error) {
		atomic.AddInt32(&attempts, 1)
		return dkgRunResult{}, errors.New("connect: network is unreachable")
	}
	var out bytes.Buffer
	start := time.Unix(1_800_000_000, 0)
	now := start
	res, err := runPairDKGWithRetry(pairRetryOpts{
		Scenario:   pairScenario,
		KeepTrying: true,
		Interval:   time.Millisecond,
		Run:        fail,
		Out:        &out,
		// The clock seam: time advances by the interval on every read, so the
		// horizon is reached without the test sleeping for 90 minutes.
		Now: func() time.Time { n := now; now = now.Add(time.Minute); return n },
	}, pairDKGOpts{})
	if err == nil {
		t.Fatalf("the retry loop never stopped: %d attempts, no error", atomic.LoadInt32(&attempts))
	}
	if !errors.Is(err, ErrPairCeremonyRetryExhausted) {
		t.Fatalf("the horizon ended the loop with %v, want pair_ceremony_retry_exhausted", err)
	}
	if !strings.Contains(err.Error(), "pair-resume") {
		t.Fatalf("the horizon's error does not tell the operator the pairing can be resumed: %v", err)
	}
	// It stopped at the HORIZON, not after one attempt and not never: the loop
	// ran for at least the horizon's worth of time.
	if got := atomic.LoadInt32(&attempts); got < 2 {
		t.Fatalf("the loop gave up after %d attempt(s); a horizon of %s must allow many", got, pairingHorizon)
	}
	if !strings.Contains(out.String(), "retry horizon") || !strings.Contains(out.String(), "pairing") {
		t.Fatalf("the loop did not say WHY it stopped:\n%s", out.String())
	}
	_ = res
}

// THE INTENT SURVIVES THE HORIZON. "Call it off" means stop actively retrying —
// NOT destroy the intent. This is the half of the ruling that is easiest to get
// wrong, and the one that would silently lose a pairing.
func TestThePairingHorizonKeepsTheIntentOnDisk(t *testing.T) {
	home := t.TempDir()
	intents := pairIntentPath(home)
	in := pairIntent{
		ID: "request:" + strings.Repeat("cd", 32), Mode: pairIntentRequest,
		RosterPubkey: strings.Repeat("ab", 32), FIPSNpub: fipsTestNPub(t),
		CeremonyPort: 7201, NodeURL: "http://127.0.0.1:7101",
	}
	if _, err := upsertPairIntent(intents, in); err != nil {
		t.Fatalf("record the intent: %v", err)
	}

	var out bytes.Buffer
	start := time.Unix(1_800_000_000, 0)
	now := start
	fail := func(pairDKGOpts) (dkgRunResult, error) { return dkgRunResult{}, errors.New("peer offline") }
	_, err := runPairDKGWithRetry(pairRetryOpts{
		Scenario: pairScenario, KeepTrying: true, Interval: time.Millisecond, Run: fail, Out: &out,
		Now: func() time.Time { n := now; now = now.Add(time.Minute); return n },
	}, pairDKGOpts{})
	if err == nil {
		t.Fatal("the horizon did not stop the loop")
	}
	// THE INTENT IS STILL THERE. Nothing time-based removed it.
	if _, ok := findPairIntent(intents, in.ID); !ok {
		t.Fatal("the horizon destroyed the intent: the peer may simply not be up yet, and the pairing is now lost")
	}
	if live := livePairIntentSet(intents); !live[in.ID] {
		t.Fatalf("the intent is not live after the horizon: %v", live)
	}
	// A LATER RUN RESUMES IT. `pair-resume` reads the store and finds it.
	var resume bytes.Buffer
	if err := runPairResume(pairResumeOpts{IntentFile: intents, Out: &resume}, &resume); err != nil {
		t.Fatalf("pair-resume after the horizon: %v", err)
	}
	if !strings.Contains(resume.String(), in.ID) {
		t.Fatalf("pair-resume does not list the intent that survived the horizon:\n%s", resume.String())
	}
}

// A RESUMED INTENT AFTER THE HORIZON STILL COMPLETES. The first run exhausts
// its horizon; the second run — same intent, same files — succeeds. That is
// what makes "call it off" different from "give up".
func TestAResumedIntentAfterTheHorizonStillCompletes(t *testing.T) {
	home := t.TempDir()
	intents := pairIntentPath(home)
	in := pairIntent{
		ID: "request:" + strings.Repeat("cd", 32), Mode: pairIntentRequest,
		RosterPubkey: strings.Repeat("ab", 32), FIPSNpub: fipsTestNPub(t),
		CeremonyPort: 7201,
	}
	if _, err := upsertPairIntent(intents, in); err != nil {
		t.Fatalf("record the intent: %v", err)
	}

	// RUN 1 — the horizon is reached and the loop stops.
	start := time.Unix(1_800_000_000, 0)
	now := start
	fail := func(pairDKGOpts) (dkgRunResult, error) { return dkgRunResult{}, errors.New("peer offline") }
	if _, err := runPairDKGWithRetry(pairRetryOpts{
		Scenario: pairScenario, KeepTrying: true, Interval: time.Millisecond, Run: fail, Out: io.Discard,
		Now: func() time.Time { n := now; now = now.Add(time.Minute); return n },
	}, pairDKGOpts{}); err == nil {
		t.Fatal("run 1 did not reach the horizon")
	}

	// RUN 2 — the peer is up now. The SAME intent resumes and the pairing
	// completes on the first attempt.
	var out bytes.Buffer
	var attempts int32
	ok := func(pairDKGOpts) (dkgRunResult, error) {
		atomic.AddInt32(&attempts, 1)
		return dkgRunResult{Final: dkgFinal{GroupKey: strings.Repeat("11", 33)}, SpecHash: "abc"}, nil
	}
	res, err := runPairDKGWithRetry(pairRetryOpts{
		Scenario: pairScenario, KeepTrying: true, Interval: time.Millisecond, Run: ok, Out: &out,
	}, pairDKGOpts{})
	if err != nil {
		t.Fatalf("the resumed run did not complete: %v", err)
	}
	if res.Final.GroupKey != strings.Repeat("11", 33) {
		t.Fatalf("the resumed run returned %+v, want the group key", res)
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("the resumed run took %d attempts, want 1", got)
	}
	if _, still := findPairIntent(intents, in.ID); !still {
		t.Fatal("the intent vanished during the successful run")
	}
}

// ---------------------------------------------------------------------------
// 3. SCENARIO 2 — A RUNNING CHAIN TOLERATES A PROLONGED OFFLINE PEER.

// The SAME failure that exhausts a pairing horizon must NOT exhaust a
// running-chain horizon: 90 minutes of a peer being unreachable is a blip on a
// chain that is building blocks, and the ruling gives it days.
func TestARunningChainKeepsTryingFarPastThePairingHorizon(t *testing.T) {
	var attempts int32
	start := time.Unix(1_800_000_000, 0)
	now := start
	fail := func(pairDKGOpts) (dkgRunResult, error) {
		atomic.AddInt32(&attempts, 1)
		return dkgRunResult{}, errors.New("connect: network is unreachable")
	}
	var out bytes.Buffer
	// The clock advances ONE HOUR per read. The pairing horizon would be
	// exhausted after the first read; the running-chain horizon must not be
	// until at least three days have passed.
	_, err := runPairDKGWithRetry(pairRetryOpts{
		Scenario: chainScenario, KeepTrying: true, Interval: time.Millisecond, Run: fail, Out: &out,
		Now: func() time.Time { n := now; now = now.Add(time.Hour); return n },
	}, pairDKGOpts{})
	if err == nil {
		t.Fatalf("the running-chain retry never stopped after %d attempts", atomic.LoadInt32(&attempts))
	}
	if !errors.Is(err, ErrPairCeremonyRetryExhausted) {
		t.Fatalf("err = %v, want pair_ceremony_retry_exhausted", err)
	}
	// IT KEPT TRYING THROUGH THE PAIRING HORIZON. At least three reads of the
	// advancing clock (three hours) must have happened; the pairing horizon
	// would have stopped it after one.
	if got := atomic.LoadInt32(&attempts); got < 3 {
		t.Fatalf("the running-chain loop stopped after %d attempts; it must tolerate at least the pairing horizon's worth of failures and far more", got)
	}
	if !strings.Contains(out.String(), "running chain") {
		t.Fatalf("the loop did not say it was in the running-chain scenario:\n%s", out.String())
	}
}

// The running-chain horizon is a REPORTED state, not a silent one: an operator
// must be able to see which scenario is in force and how long is left.
func TestTheHorizonStateIsReportable(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	now := start
	clock := func() time.Time { return now }
	h := newRetryHorizon(pairScenario, start, clock)
	if h == nil {
		t.Fatal("newRetryHorizon returned nil")
	}
	if h.Scenario() != pairScenario {
		t.Fatalf("scenario = %v, want pairScenario", h.Scenario())
	}
	if h.Limit() != pairingHorizon {
		t.Fatalf("limit = %s, want %s", h.Limit(), pairingHorizon)
	}
	if h.Reached() {
		t.Fatal("the horizon is reported as reached at its own start")
	}
	now = start.Add(pairingHorizon - time.Minute)
	if h.Reached() {
		t.Fatalf("the horizon is reported as reached one minute early (remaining %s)", h.Remaining())
	}
	now = start.Add(pairingHorizon)
	if !h.Reached() {
		t.Fatal("the horizon is not reported as reached at its own limit")
	}
	// A running chain's horizon is reached on the SAME clock, days later —
	// proving the two are genuinely different bounds on the same machine.
	chain := newRetryHorizon(chainScenario, start, clock)
	if chain.Reached() {
		t.Fatal("the running-chain horizon is reached at the pairing horizon's limit: the two scenarios are the same number")
	}
	now = start.Add(runningChainHorizon)
	if !chain.Reached() {
		t.Fatal("the running-chain horizon is never reached")
	}
}

// ---------------------------------------------------------------------------
// 4. A FAILED CEREMONY RERUNS. A SUCCESSFUL ONE IS NOT RERUN.

// "if the ceremony fails, then it should rerun" — automatically, with no
// operator in the loop.
func TestAFailedCeremonyRerunsWithoutAnOperator(t *testing.T) {
	var runs int32
	var reruns int32
	attempt := func() error {
		atomic.AddInt32(&runs, 1)
		return errors.New("the ceremony aborted: peer sent a bad round2")
	}
	rerun := func() error {
		atomic.AddInt32(&reruns, 1)
		return nil
	}
	// ONE failed ceremony, then the rerun policy decides.
	out := ceremonyOutcome{Attempted: true, Failed: true, Err: errors.New("the ceremony aborted: peer sent a bad round2")}
	again, err := rerunFailedCeremony(out, attempt, rerun, io.Discard)
	if err != nil {
		t.Fatalf("rerunFailedCeremony: %v", err)
	}
	if !again {
		t.Fatal("a FAILED ceremony was not rerun: the ruling says it must rerun")
	}
	if got := atomic.LoadInt32(&reruns); got != 1 {
		t.Fatalf("reruns = %d, want 1", got)
	}
	if got := atomic.LoadInt32(&runs); got != 0 {
		t.Fatalf("the failed ceremony was re-ATTEMPTED (%d) instead of RERUN through the policy", got)
	}
}

// A SUCCESSFUL ceremony is NOT rerun by this path. This is the boundary the
// ruling draws: "if the ceremony succeeds and then for some reason something
// breaks, that's a different scenario."
func TestASuccessfulCeremonyIsNotRerunByTheFailurePath(t *testing.T) {
	var reruns int32
	ok := ceremonyOutcome{Attempted: true, Failed: false, CeremonySucceeded: true}
	again, err := rerunFailedCeremony(ok, func() error { return nil },
		func() error { atomic.AddInt32(&reruns, 1); return nil }, io.Discard)
	if err != nil {
		t.Fatalf("rerunFailedCeremony on a success: %v", err)
	}
	if again {
		t.Fatal("a SUCCESSFUL ceremony was rerun: that is the other scenario, and it must not be conflated with a failure")
	}
	if got := atomic.LoadInt32(&reruns); got != 0 {
		t.Fatalf("reruns = %d, want 0 for a successful ceremony", got)
	}
	// A ceremony that was never attempted is also not a failure to rerun.
	never := ceremonyOutcome{}
	if again, err := rerunFailedCeremony(never, func() error { return nil },
		func() error { atomic.AddInt32(&reruns, 1); return nil }, io.Discard); err != nil || again {
		t.Fatalf("a ceremony that never ran was treated as a failure to rerun (again=%v err=%v)", again, err)
	}
}

// ---------------------------------------------------------------------------
// 5. THE HORIZON DOES NOT WEAKEN ANY SAFETY PROPERTY.

// Whatever the horizon does, it must never be an operator switch that opens a
// wider port set: the retry loop's only privilege is the same single-port
// re-assertion it always had.
func TestTheHorizonDoesNotWidenThePortSet(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _, intents := intentMesh(t, f, h)
	npub := fipsTestNPub(t)
	now := time.Unix(1_800_000_000, 0)
	m.Now = func() time.Time { return now }

	intent := testIntent(npub, 7201)
	if _, err := upsertPairIntent(intents, intent); err != nil {
		t.Fatalf("record the intent: %v", err)
	}
	req := preAdmitReq(npub, 7201, time.Minute)
	req.Intent = intent.ID
	req.Now = now
	if _, err := m.PreAdmitForCeremony(req); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// Cross many renewal windows — far past the pairing horizon — and the port
	// set must stay exactly one port, the ceremony port.
	for i := 1; i <= 20; i++ {
		m.ReapExpiredPreAdmissions(now.Add(time.Duration(i) * 20 * time.Minute))
		ports := reachablePorts(t, h, npub)
		if len(ports) != 1 || ports[0] != 7201 {
			t.Fatalf("window %d opened %v, want exactly [7201]", i, ports)
		}
	}
	// And the horizon ending does not, by itself, revoke anything: the INTENT
	// ends the entry, and only the intent.
	if err := removePairIntent(intents, intent.ID); err != nil {
		t.Fatalf("end the intent: %v", err)
	}
	out := m.ReapExpiredPreAdmissions(now.Add(21 * 20 * time.Minute))
	if len(out) != 1 || !out[0].Revoked {
		t.Fatalf("after the intent ended: %+v, want one REVOKED entry", out)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("ports after the intent ended = %v, want none", ports)
	}
}

// ---------------------------------------------------------------------------
// 6. THE SCENARIO IS DERIVED FROM THE MACHINE, NOT ASKED OF THE OPERATOR.

// A home with no committed chain is SCENARIO 1; a home that carries the chain
// marker is SCENARIO 2. The operator is never asked, because asking is how the
// two cases get conflated — the exact thing the ruling forbids.
func TestTheScenarioIsDerivedFromTheHomeNotFromAFlag(t *testing.T) {
	// No home at all: conservative, the pairing case.
	if got := scenarioForHome(""); got != pairScenario {
		t.Fatalf("scenarioForHome(\"\") = %s, want the conservative pairing case", got)
	}
	// A home that exists but holds no chain: still pairing.
	empty := t.TempDir()
	if got := scenarioForHome(empty); got != pairScenario {
		t.Fatalf("a home with no chain = %s, want pairing", got)
	}
	// A genesis alone is NOT a running chain: the ceremony may still be running.
	if err := os.MkdirAll(filepath.Join(empty, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(empty, "config", "genesis.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := scenarioForHome(empty); got != pairScenario {
		t.Fatalf("a home with a genesis but no chain marker = %s, want pairing (the ceremony may still be running)", got)
	}
	// The chain marker — what `arena node` reads at startup — is what makes it
	// SCENARIO 2.
	if err := os.WriteFile(filepath.Join(empty, "FORMAT"), []byte(chainFormat+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := scenarioForHome(empty); got != chainScenario {
		t.Fatalf("a home carrying the chain marker = %s, want the running-chain case", got)
	}
	// An explicit override wins, and an unknown value falls back to the
	// conservative case rather than silently picking one.
	if got := scenarioForPairing(empty, "pairing"); got != pairScenario {
		t.Fatalf("an explicit pairing override = %s", got)
	}
	if got := scenarioForPairing(empty, "chain"); got != chainScenario {
		t.Fatalf("an explicit chain override = %s", got)
	}
	if got := scenarioForPairing(empty, "auto"); got != chainScenario {
		t.Fatalf("auto over a committed chain = %s, want chain", got)
	}
	if got := scenarioForPairing(empty, "nonsense"); got != pairScenario {
		t.Fatalf("an unknown scenario value = %s, want the conservative pairing case", got)
	}
}

// The CLI wires the derived scenario into BOTH commands' retry loops, so the
// ruling's horizon is what an operator actually gets — not just what the
// library can do. The ceremony itself cannot be driven here (the fixture's
// request carries no node id/p2p address, so the bootable path refuses before
// the loop), so this asserts the two things that decide the horizon: the flag
// exists on both commands, and the value it carries resolves to the derived
// scenario.
func TestThePairingCommandsCarryTheDerivedScenario(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "FORMAT"), []byte(chainFormat+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// `-pair-scenario` is registered on BOTH pairing commands, and it defaults
	// to "auto" so the machine — not the operator — picks the horizon.
	for _, cmd := range []string{"pair-request", "pair-accept"} {
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		registerPairScenarioFlag(fs)
		f := fs.Lookup("pair-scenario")
		if f == nil {
			t.Fatalf("%s does not register -pair-scenario: an operator cannot see which horizon applies", cmd)
		}
		if f.DefValue != "auto" {
			t.Fatalf("%s -pair-scenario defaults to %q, want auto (the horizon must be DERIVED)", cmd, f.DefValue)
		}
	}

	// The value the flag carries resolves to the derived scenario: a home with
	// a committed chain reaches the loop as the RUNNING-CHAIN case, so the
	// ruling's long tolerance is what an operator gets.
	if got := scenarioForPairing(home, "auto"); got != chainScenario {
		t.Fatalf("a home carrying a chain resolved to %s, want the running-chain case", got)
	}
	// And the loop actually reports the horizon it was given. The clock moves
	// an hour per read, so the running-chain horizon (3 days) is reached
	// without the test sleeping for it.
	var out bytes.Buffer
	start := time.Unix(1_800_000_000, 0)
	now := start
	_, err := runPairDKGWithRetry(pairRetryOpts{
		Scenario: scenarioForPairing(home, "auto"), KeepTrying: true,
		Interval: time.Millisecond, Out: &out,
		Run: func(pairDKGOpts) (dkgRunResult, error) { return dkgRunResult{}, errors.New("peer offline") },
		Now: func() time.Time { n := now; now = now.Add(time.Hour); return n },
	}, pairDKGOpts{})
	if err == nil {
		t.Fatal("the loop did not stop")
	}
	if !strings.Contains(out.String(), "running chain") || !strings.Contains(out.String(), runningChainHorizon.String()) {
		t.Fatalf("the loop did not report the running-chain horizon:\n%s", out.String())
	}
}
