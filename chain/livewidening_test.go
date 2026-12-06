package main

// LIVE WIDENING — the supervisor's process table is a running function of the
// COMMITTED validator set, not a value fixed at process start.
//
// The owner's requirement is that a running 2-validator gateway "smoothly
// integrates" a third validator. Stage F already makes CometBFT widen (the
// membership fact's ValidatorUpdates); Stage G already derives the startup
// width from the committed set. What remained was that `arena gateway` sized
// its table once, at boot, and read no committed state afterwards, so a
// validator admitted later needed a restart.
//
// The rules these tests pin:
//   - a poll of the committed roster starts exactly the DELTA (one slot for an
//     admitted member) and leaves the running processes untouched;
//   - a second poll with the same roster changes nothing (idempotent), so a
//     1 s loop does not restart validators;
//   - a slot started by the loop is built by the SAME argv builder as one
//     started at boot: same flags, same power, same mesh peers;
//   - a failed committed-state read leaves every healthy validator running;
//   - a roster that no longer names a member stops that member's slot.
//
// No process is a real `arena node`: the binary is a stand-in that blocks, so
// these assert the process table and argv, not a consensus run. The live
// three-process acceptance is TestStageFLiveGatewayWidensToThirdValidator.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// blockingNode writes a stand-in `arena node` that blocks, so the supervisor
// can start and stop it for real without opening a port.
func blockingNode(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "blocking-node")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// liveStateServer publishes a committed Params document at /state, exactly the
// shape a node's mesh listener serves (app.go: Snapshot -> {"params": ...}).
func liveStateServer(t *testing.T, p Params) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/state" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"params": p})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func liveRoster(n int) []ValidatorKey {
	out := make([]ValidatorKey, n)
	for i := 0; i < n; i++ {
		out[i] = ValidatorKey{
			Pubkey:          fmt.Sprintf("%064d", i+1),
			Name:            validatorLabel(i),
			Index:           i + 1,
			ConsensusPubkey: strings.Repeat(fmt.Sprintf("%x", i+1), 32),
		}
	}
	return out
}

// TestCommittedParamsFromLiveReadsTheState: the live source is the running
// node's /state, and a dead endpoint must fall through to the next validator
// rather than blind the gateway.
func TestCommittedParamsFromLiveReadsTheState(t *testing.T) {
	srv := liveStateServer(t, Params{Validators: liveRoster(3)})
	p, err := committedParamsFromLive([]string{srv.URL + "/state"}, time.Second)
	if err != nil {
		t.Fatalf("read committed Params: %v", err)
	}
	if len(p.Validators) != 3 {
		t.Fatalf("committed roster has %d members, want 3", len(p.Validators))
	}

	// The first endpoint is down: the gateway must try the next one.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	dead.Close()
	p, err = committedParamsFromLive([]string{dead.URL + "/state", srv.URL + "/state"}, time.Second)
	if err != nil {
		t.Fatalf("fall through a dead endpoint: %v", err)
	}
	if len(p.Validators) != 3 {
		t.Fatalf("fall-through roster has %d members, want 3", len(p.Validators))
	}

	// Every endpoint down is an error, never a zero-member roster: a zero width
	// would stop every healthy validator.
	if _, err := committedParamsFromLive([]string{dead.URL + "/state"}, 500*time.Millisecond); err == nil {
		t.Fatal("an unreachable committed-state source must be an error")
	}
}

// TestSupervisorReconcileStartsOnlyTheDelta: a poll that reports a third member
// starts exactly that slot, leaves the two running processes untouched, and a
// second identical poll changes nothing.
func TestSupervisorReconcileStartsOnlyTheDelta(t *testing.T) {
	bin := blockingNode(t)
	dir := t.TempDir()
	sup := &supervisor{
		n:    2,
		ids:  []string{liveRoster(2)[0].Pubkey, liveRoster(2)[1].Pubkey},
		bin:  bin,
		root: dir,
		logs: dir,
		// The widened slot must inherit the same mesh flags as a boot start.
		meshHost:  "127.0.0.1",
		meshPeers: "127.0.0.1:7101,127.0.0.1:7102,127.0.0.1:7103",
	}
	sup.ensure()
	for i := 0; i < 2; i++ {
		if err := sup.start(i); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
	}
	defer func() {
		for i := 0; i < 3; i++ {
			sup.stop(i)
		}
	}()

	roster := liveRoster(3)
	ids := []string{roster[0].Pubkey, roster[1].Pubkey, roster[2].Pubkey}
	started, stopped := sup.reconcile(ids)
	if len(started) != 1 || started[0] != 2 {
		t.Fatalf("first poll started %v, want [2] (the new member only)", started)
	}
	if len(stopped) != 0 {
		t.Fatalf("first poll stopped %v, want none: a widening must not touch running validators", stopped)
	}
	for i := 0; i < 3; i++ {
		if !sup.running(i) {
			t.Fatalf("validator %d is not running after the widening", i+1)
		}
	}
	if got := sup.count(); got != 3 {
		t.Fatalf("count = %d after the widening, want 3", got)
	}

	// EQUAL IN EVERY WAY: the slot started by the loop is built by the same
	// argv builder as one started at boot.
	live := strings.Join(sup.argsFor(2), " ")
	boot := strings.Join(nodeArgs(sup.root, 2, sup.relays, sup.commitMax, sup.meshHost, sup.meshPeers), " ")
	if live != boot {
		t.Fatalf("widened validator argv %q differs from boot argv %q", live, boot)
	}
	for _, want := range []string{"-i 3", "-mesh-host 127.0.0.1", "-mesh-peers 127.0.0.1:7101,127.0.0.1:7102,127.0.0.1:7103"} {
		if !strings.Contains(live, want) {
			t.Fatalf("widened validator argv = %q, want %q", live, want)
		}
	}

	// IDEMPOTENT: the next poll sees the same roster and must do nothing.
	started, stopped = sup.reconcile(ids)
	if len(started) != 0 || len(stopped) != 0 {
		t.Fatalf("second poll started %v / stopped %v, want no change", started, stopped)
	}
	for i := 0; i < 3; i++ {
		if !sup.running(i) {
			t.Fatalf("validator %d was disturbed by an identical poll", i+1)
		}
	}
}

// TestSupervisorReconcileStopsADroppedMember: the set arithmetic is total, so a
// roster that no longer names the third member stops that slot. This is the
// reverse delta; a removal must not leave an orphan.
func TestSupervisorReconcileStopsADroppedMember(t *testing.T) {
	bin := blockingNode(t)
	dir := t.TempDir()
	roster := liveRoster(3)
	sup := &supervisor{
		n:    3,
		ids:  []string{roster[0].Pubkey, roster[1].Pubkey, roster[2].Pubkey},
		bin:  bin,
		root: dir,
		logs: dir,
	}
	sup.ensure()
	for i := 0; i < 3; i++ {
		if err := sup.start(i); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
	}
	defer func() {
		for i := 0; i < 3; i++ {
			sup.stop(i)
		}
	}()

	started, stopped := sup.reconcile([]string{roster[0].Pubkey, roster[1].Pubkey})
	if len(started) != 0 {
		t.Fatalf("shrink started %v, want none", started)
	}
	if len(stopped) != 1 || stopped[0] != 2 {
		t.Fatalf("shrink stopped %v, want [2]", stopped)
	}
	if sup.running(2) {
		t.Fatal("the dropped member is still running: the supervisor orphaned a slot")
	}
	if sup.count() != 2 {
		t.Fatalf("count = %d after the shrink, want 2", sup.count())
	}
	for i := 0; i < 2; i++ {
		if !sup.running(i) {
			t.Fatalf("surviving validator %d was stopped by a shrink it was not part of", i+1)
		}
	}
}

// TestSupervisorWideningRespectsADemoStoppedSlot: the dev-admin stop route must
// not be undone by the next poll. A slot the operator stopped stays stopped,
// while a genuinely new member still starts.
func TestSupervisorWideningRespectsADemoStoppedSlot(t *testing.T) {
	bin := blockingNode(t)
	dir := t.TempDir()
	roster := liveRoster(2)
	sup := &supervisor{
		n:    2,
		ids:  []string{roster[0].Pubkey, roster[1].Pubkey},
		bin:  bin,
		root: dir,
		logs: dir,
	}
	sup.ensure()
	for i := 0; i < 2; i++ {
		if err := sup.start(i); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
	}
	defer func() {
		for i := 0; i < 3; i++ {
			sup.stop(i)
		}
	}()

	// Exactly what /api/admin/validator/2/stop does.
	sup.stopHeld(1)
	started, _ := sup.reconcile([]string{roster[0].Pubkey, roster[1].Pubkey})
	if len(started) != 0 || sup.running(1) {
		t.Fatalf("the widening loop undid a demo-control stop: started %v, running(2)=%v", started, sup.running(1))
	}

	// A newly admitted member is a different slot and must still start.
	roster3 := liveRoster(3)
	started, _ = sup.reconcile([]string{roster3[0].Pubkey, roster3[1].Pubkey, roster3[2].Pubkey})
	if len(started) != 1 || started[0] != 2 {
		t.Fatalf("widening with a demo-stopped slot started %v, want [2]", started)
	}
	if sup.running(1) {
		t.Fatal("the demo-stopped slot came back when a third member was admitted")
	}
}

// TestSupervisorReconcileKeepsRunningOnReadFailure: a transient committed-state
// failure is not evidence the set shrank. The poll reports the error and the
// healthy validators keep running untouched.
func TestSupervisorReconcileKeepsRunningOnReadFailure(t *testing.T) {
	bin := blockingNode(t)
	dir := t.TempDir()
	sup := &supervisor{n: 2, ids: []string{"a", "b"}, bin: bin, root: dir, logs: dir}
	sup.ensure()
	for i := 0; i < 2; i++ {
		if err := sup.start(i); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
	}
	defer func() {
		for i := 0; i < 2; i++ {
			sup.stop(i)
		}
	}()

	started, stopped, err := sup.widenOnce(func() (Params, error) {
		return Params{}, fmt.Errorf("node unreachable")
	})
	if err == nil {
		t.Fatal("a failed committed-state read must be reported")
	}
	if len(started) != 0 || len(stopped) != 0 {
		t.Fatalf("failed read started %v / stopped %v, want no change", started, stopped)
	}
	for i := 0; i < 2; i++ {
		if !sup.running(i) {
			t.Fatalf("validator %d was stopped by a failed read", i+1)
		}
	}
	if sup.count() != 2 {
		t.Fatalf("count = %d after a failed read, want 2", sup.count())
	}

	// A legacy chain with no committed roster has no width to derive: it must
	// keep the startup table, not shrink to zero.
	started, stopped, err = sup.widenOnce(func() (Params, error) { return Params{}, nil })
	if err != nil {
		t.Fatalf("legacy roster: %v", err)
	}
	if len(started) != 0 || len(stopped) != 0 {
		t.Fatalf("legacy roster started %v / stopped %v, want no change", started, stopped)
	}
	if !sup.running(0) || !sup.running(1) {
		t.Fatal("a legacy chain's empty roster stopped healthy validators")
	}
}
