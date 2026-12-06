package main

// STAGE G: the chain must scale from 2 to 16 validators. Nothing that serves,
// supervises or signs may be sized by a compiled four; each width is derived
// from the chain's committed validator set (Params.Validators). A gateway or
// supervisor built WITHOUT a committed set keeps the legacy four-validator
// default, so an existing single-host four-validator run is unchanged.
//
// These tests name the widths they exercise (2, 4, 8, 16) and assert on the
// count, not on a substring: a fan-out that silently serves four of eight is
// exactly the defect.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeGenesis builds the one artefact the gateway reads its width from: the
// committed app_state in validator 1's genesis.json.
func writeGenesis(t *testing.T, root string, p Params) {
	t.Helper()
	dir := filepath.Join(homeOf(root, 0), "config")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"app_state": p})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "genesis.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rosterOfSize(n int) []ValidatorKey {
	out := make([]ValidatorKey, n)
	for i := range out {
		out[i] = ValidatorKey{Pubkey: validatorLabel(i), Name: validatorLabel(i), Index: i + 1}
	}
	return out
}

// TestGatewayFanOutDerivesFromValidatorCount: every dev route that fans out to
// the validators must fan out to the COMMITTED count. /api/network and
// /api/publish answer with one entry per validator, so their body length is the
// width the gateway actually serves; /api/state, /api/bid and /api/tx iterate
// the same width and must not answer off the end (they return 503 when no
// validator runs, not a panic).
func TestGatewayFanOutDerivesFromValidatorCount(t *testing.T) {
	for _, n := range []int{2, 4, 8, 16} {
		deps := gatewayTestDeps()
		deps.sup = &supervisor{n: n}
		h := gatewayMux(deps, true)

		for _, path := range []string{"/api/network", "/api/publish"} {
			rec := serve(h, http.MethodGet, path)
			if rec.Code != http.StatusOK {
				t.Fatalf("%d validators: %s status = %d, want 200; body %s", n, path, rec.Code, rec.Body.String())
			}
			var out []map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("%d validators: %s body is not a JSON array: %v; %s", n, path, err, rec.Body.String())
			}
			if len(out) != n {
				t.Fatalf("%d validators: %s fanned out to %d entries, want %d: the gateway is still sized by a literal", n, path, len(out), n)
			}
			for i, row := range out {
				if got := int(row["index"].(float64)); got != i+1 {
					t.Fatalf("%d validators: %s entry %d has index %d, want %d", n, path, i, got, i+1)
				}
				if got := row["name"]; got != validatorLabel(i) {
					t.Fatalf("%d validators: %s entry %d names %q, want %q", n, path, i, got, validatorLabel(i))
				}
			}
		}

		// The single-validator routes iterate the same width. With no process
		// running they answer 503; a width larger than the old array would
		// previously index off its end before answering.
		for _, probe := range []struct{ method, path string }{
			{http.MethodGet, "/api/state"},
			{http.MethodGet, "/api/bid?id=" + hx(0)},
			{http.MethodPost, "/api/tx"},
		} {
			rec := serve(h, probe.method, probe.path)
			if rec.Code != http.StatusServiceUnavailable && rec.Code != http.StatusBadRequest {
				t.Fatalf("%d validators: %s %s status = %d, want 503 (no validator) or 400 (bad body), not a panic", n, probe.method, probe.path, rec.Code)
			}
		}
	}
}

// TestGatewayDemoControlAddressesEveryValidator: the dev stop/start route used
// to refuse any index above 4, so a 16-validator chain's last twelve validators
// could not be controlled from the UI. The bound is the set's width, and the
// refusal names that width.
func TestGatewayDemoControlAddressesEveryValidator(t *testing.T) {
	for _, n := range []int{2, 4, 8, 16} {
		deps := gatewayTestDeps()
		deps.demoControls = true
		deps.sup = &supervisor{n: n}
		h := gatewayMux(deps, true)

		rec := serve(h, http.MethodPost, fmt.Sprintf("/api/admin/validator/%d/stop", n))
		if rec.Code != http.StatusOK {
			t.Fatalf("%d validators: stop validator %d = %d (%s), want 200", n, n, rec.Code, rec.Body.String())
		}
		rec = serve(h, http.MethodPost, fmt.Sprintf("/api/admin/validator/%d/stop", n+1))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%d validators: stop validator %d = %d, want 400", n, n+1, rec.Code)
		}
		if want := fmt.Sprintf("validator 1-%d", n); !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("%d validators: refusal = %s, want it to name %q", n, rec.Body.String(), want)
		}
	}
}

// TestGatewayValidatorCountReadsCommittedRoster: the width is read from the
// chain root's committed Params, never from a CLI flag that could disagree with
// the chain. A genesis that predates the roster has no size to read and keeps
// the legacy four-validator default.
func TestGatewayValidatorCountReadsCommittedRoster(t *testing.T) {
	for _, n := range []int{2, 4, 8, 16} {
		root := t.TempDir()
		writeGenesis(t, root, Params{Validators: rosterOfSize(n)})
		got, err := gatewayValidatorCount(root)
		if err != nil {
			t.Fatalf("%d validators: %v", n, err)
		}
		if got != n {
			t.Fatalf("gatewayValidatorCount = %d for a %d-validator genesis, want %d", got, n, n)
		}
	}

	root := t.TempDir()
	writeGenesis(t, root, Params{})
	if got, err := gatewayValidatorCount(root); err != nil || got != defaultValidatorCount {
		t.Fatalf("legacy genesis: count = %d, err = %v; want the legacy default %d, nil", got, err, defaultValidatorCount)
	}

	if _, err := gatewayValidatorCount(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a root with no genesis must be refused by name, not silently supervised as four")
	}
}

// TestSupervisorCountDerivesFromSet: the supervisor's process table is sized by
// the set, and its argv builder addresses every member. A supervisor built with
// no set keeps the legacy four, so a 4-validator run is unchanged.
func TestSupervisorCountDerivesFromSet(t *testing.T) {
	for _, n := range []int{2, 4, 8, 16} {
		sup := &supervisor{n: n, root: "run/chain"}
		if got := sup.count(); got != n {
			t.Fatalf("count = %d for a %d-validator set, want %d", got, n, n)
		}
		sup.ensure()
		if len(sup.procs) != n || len(sup.want) != n {
			t.Fatalf("%d validators: process table has %d procs / %d want, want %d each", n, len(sup.procs), len(sup.want), n)
		}
		last := sup.argsFor(n - 1)
		if joined := strings.Join(last, " "); !strings.Contains(joined, fmt.Sprintf("-i %d", n)) {
			t.Fatalf("%d validators: last validator argv = %v, want -i %d", n, last, n)
		}
		if sup.running(n) {
			t.Fatalf("%d validators: running(%d) = true for a slot beyond the set", n, n)
		}
		sup.stop(n) // must be a no-op, not an index off the end
	}

	// The legacy default: no committed set, four validators, exactly as before.
	sup := &supervisor{}
	if got := sup.count(); got != defaultValidatorCount {
		t.Fatalf("a supervisor with no set reports %d validators, want the legacy default %d", got, defaultValidatorCount)
	}
	sup.ensure()
	if len(sup.procs) != defaultValidatorCount {
		t.Fatalf("legacy supervisor allocated %d slots, want %d", len(sup.procs), defaultValidatorCount)
	}
}

// TestSupervisorStartsEveryValidatorInSet: the start loop must START n
// processes, not n capped at four. The bin is a stand-in that blocks, so the
// test proves the supervisor's process table and argv, not a consensus run.
func TestSupervisorStartsEveryValidatorInSet(t *testing.T) {
	const n = 8
	dir := t.TempDir()
	bin := filepath.Join(dir, "blocking-node")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sup := &supervisor{n: n, bin: bin, root: dir, logs: dir}
	for i := 0; i < sup.count(); i++ {
		if err := sup.start(i); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
	}
	for i := 0; i < n; i++ {
		if !sup.running(i) {
			t.Fatalf("validator %d is not running: the supervisor started fewer than %d", i+1, n)
		}
	}
	if sup.running(n) {
		t.Fatalf("running(%d) = true for a slot outside a %d-validator set", n, n)
	}
	for i := 0; i < n; i++ {
		sup.stop(i)
	}
}

// TestValidatorCountBoundedByFrostCeiling: 2 is the floor (a set of one holds
// no threshold) and 16 is the FROST tool's ceiling (frost/src/main.rs:67-68
// refuses max > 16). `arena init` must refuse 17 before it wipes a root.
func TestValidatorCountBoundedByFrostCeiling(t *testing.T) {
	for _, n := range []int{2, 3, 4, 8, 15, 16} {
		if err := validValidatorCount(n); err != nil {
			t.Fatalf("validValidatorCount(%d) = %v, want nil", n, err)
		}
	}
	for _, n := range []int{-1, 0, 1, 17, 32} {
		if err := validValidatorCount(n); err == nil {
			t.Fatalf("validValidatorCount(%d) = nil, want a refusal", n)
		}
	}
}
