package main

// AUDIT-FOLLOWUP acceptance tests for spec Item 3 (branch
// feat/item-3-cohort-signing). Every test below FAILS on 02e476b and passes
// only with its fix:
//
//	1  one corrupt sibling in config/cohorts/ must not abort the whole scan
//	2  the cohort path must refuse a share written for ANOTHER participant
//	3  a symlinked cohort frost_key.json must not be followed out of tree
//	4  /frost/* must not hand a REMOTE PEER this host's filesystem paths
//
// FIX 5 (a dead parameter, a dead function and one overclaiming comment) has no
// behaviour to test; its evidence is the diff and the gates, and it is stated as
// such rather than dressed up as a test.

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// FIX 1 — os.ReadDir returns entries SORTED, and the scan used to return on the
// first file that was not valid JSON. A corrupt file in an EARLIER-sorting
// cohort directory therefore hid a good share in a later one, and with no
// matching legacy file the node log.Fatalf'd at startup and answered 500 on
// /frost/* -- exactly the symptom the cohort-primary ordering removed.
//
// It is plausible in the field: an interrupted `arena dkg` leaves a half-written
// config/cohorts/<c>/frost_key.json.

// item3TruncatedShare is the shape a half-written key record has: valid JSON
// text cut off mid-string.
const item3TruncatedShare = `{"cohort":"aaa-broken","group_key":"02f895167441e069fadb1965a1e2b`

func TestItem3FollowupCorruptCohortDoesNotShadowAGoodOne(t *testing.T) {
	const group = "02f895167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	myPub := NostrPubkeyHex(newKey(t))
	roster := []ValidatorKey{{Pubkey: myPub, Index: 1}, {Pubkey: NostrPubkeyHex(newKey(t)), Index: 2}}

	// `aaa-` sorts before `zzz-` in os.ReadDir's ordering, which is the whole
	// point: the corrupt entry is reached first.
	t.Run("corrupt EARLIER, good LATER", func(t *testing.T) {
		home := t.TempDir()
		writeRaw(t, filepath.Join(home, "config", "cohorts", "aaa-broken", "frost_key.json"), item3TruncatedShare)
		item3WriteShare(t, home, "zzz-good", group, json.RawMessage(`{"k":1}`))

		fk, src, err := loadShareForGroup(home, group, roster, myPub, 0)
		if err != nil {
			t.Fatalf("a corrupt earlier-sorting cohort aborted the scan and hid a good later one: %v", err)
		}
		if fk.Participant != 1 || !strings.Contains(src, "zzz-good") {
			t.Fatalf("loaded %q as participant %d, want the zzz-good cohort as participant 1", src, fk.Participant)
		}
	})

	// The control the audit executed: this ordering already worked, so the
	// suite above cannot be passing for an unrelated reason.
	t.Run("good EARLIER, corrupt LATER", func(t *testing.T) {
		home := t.TempDir()
		item3WriteShare(t, home, "aaa-good", group, json.RawMessage(`{"k":1}`))
		writeRaw(t, filepath.Join(home, "config", "cohorts", "zzz-broken", "frost_key.json"), item3TruncatedShare)

		_, src, err := loadShareForGroup(home, group, roster, myPub, 0)
		if err != nil || !strings.Contains(src, "aaa-good") {
			t.Fatalf("source %q, err %v; want the aaa-good cohort", src, err)
		}
	})

	// An unreadable file is skipped, not fatal (the audit's chmod-000 probe):
	// the scan keeps looking, exactly as it does for a corrupt one.
	t.Run("unreadable EARLIER, good LATER", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root, where mode 000 does not deny a read")
		}
		home := t.TempDir()
		locked := filepath.Join(home, "config", "cohorts", "aaa-locked", "frost_key.json")
		writeRaw(t, locked, `{"group_key":"`+group+`","key_package":{"k":1}}`)
		if err := os.Chmod(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		item3WriteShare(t, home, "zzz-good", group, json.RawMessage(`{"k":1}`))

		_, src, err := loadShareForGroup(home, group, roster, myPub, 0)
		if err != nil || !strings.Contains(src, "zzz-good") {
			t.Fatalf("source %q, err %v; an unreadable sibling must be skipped, not fatal", src, err)
		}
	})

	// Nothing matches: the refusal must still name the candidate it rejected,
	// with the parse error -- a corrupt file is not "no file here".
	t.Run("corrupt only: the refusal names the path and the parse error", func(t *testing.T) {
		home := t.TempDir()
		bad := filepath.Join(home, "config", "cohorts", "aaa-broken", "frost_key.json")
		writeRaw(t, bad, item3TruncatedShare)

		_, _, err := loadShareForGroup(home, group, roster, myPub, 0)
		if err == nil {
			t.Fatal("a home whose only cohort key is corrupt must refuse")
		}
		if !strings.Contains(err.Error(), bad) {
			t.Fatalf("the refusal does not name the corrupt path: %v", err)
		}
		if !strings.Contains(err.Error(), "is not valid JSON") {
			t.Fatalf("the refusal does not carry the parse error: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// FIX 2 — the cohort path discarded the file's own `participant` and stamped the
// roster index over it, so a share written for ANOTHER participant was accepted
// and silently rewritten. The legacy path refuses the same mismatch.

func TestItem3FollowupCohortShareForAnotherParticipantIsRefused(t *testing.T) {
	group := "02" + strings.Repeat("ab", 32)
	me, other := newKey(t), newKey(t)
	myPub := NostrPubkeyHex(me)
	// This node is #2 in the committed roster and runs as -i 1 locally.
	roster := []ValidatorKey{{Pubkey: NostrPubkeyHex(other), Index: 1}, {Pubkey: myPub, Index: 2}}
	posIdx := 1

	t.Run("a declared participant that is not this node's is refused", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "config", "cohorts", "cohort-2")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
			"group_key": group, "participant": 1, "key_package": map[string]any{"k": 1},
		})

		_, _, err := loadShareForGroup(home, group, roster, myPub, posIdx)
		if err == nil {
			t.Fatal("a cohort share written for another participant was accepted and rewritten")
		}
		if !strings.Contains(err.Error(), "participant") {
			t.Fatalf("the refusal does not name the participant mismatch: %v", err)
		}
	})

	// The DKG record carries NO participant field (cmd_dkg.go writes only
	// cohort/group_key/key_package/public_key_package), and that shape must keep
	// working: the roster index is the authority for where the share is expected.
	t.Run("the dkg record has no participant and still loads", func(t *testing.T) {
		home := t.TempDir()
		item3WriteShare(t, home, "cohort-2", group, json.RawMessage(`{"k":1}`))
		fk, _, err := loadShareForGroup(home, group, roster, myPub, posIdx)
		if err != nil {
			t.Fatalf("a DKG-written share must load: %v", err)
		}
		if fk.Participant != 2 {
			t.Fatalf("participant = %d, want the ROSTER index 2", fk.Participant)
		}
	})

	// A declared participant that AGREES is not a refusal.
	t.Run("a matching declared participant loads", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "config", "cohorts", "cohort-2")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
			"group_key": group, "participant": 2, "key_package": map[string]any{"k": 1},
		})
		fk, _, err := loadShareForGroup(home, group, roster, myPub, posIdx)
		if err != nil {
			t.Fatalf("a share whose declared participant agrees with the roster must load: %v", err)
		}
		if fk.Participant != 2 {
			t.Fatalf("participant = %d, want 2", fk.Participant)
		}
	})
}

// ---------------------------------------------------------------------------
// FIX 3 — os.ReadFile FOLLOWS a file symlink, so a symlinked frost_key.json
// inside a cohort directory read a file from OUTSIDE the tree. A symlinked
// DIRECTORY is already skipped by e.IsDir(); the file link was not.

func TestItem3FollowupSymlinkedShareIsNotFollowed(t *testing.T) {
	group := "02" + strings.Repeat("cd", 32)
	myPub := NostrPubkeyHex(newKey(t))
	roster := []ValidatorKey{{Pubkey: myPub, Index: 1}}

	home := t.TempDir()
	// A perfectly good key record, but OUTSIDE config/cohorts/.
	outside := filepath.Join(home, "elsewhere", "planted.json")
	if err := os.MkdirAll(filepath.Dir(outside), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, outside, map[string]any{"group_key": group, "key_package": map[string]any{"k": 1}})

	dir := filepath.Join(home, "config", "cohorts", "cohort-2")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "frost_key.json")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are unavailable here: %v", err)
	}

	_, _, err := loadShareForGroup(home, group, roster, myPub, 0)
	if err == nil {
		t.Fatal("a symlinked frost_key.json was followed out of tree")
	}
	if !strings.Contains(err.Error(), link) {
		t.Fatalf("the refusal does not name the link it skipped: %v", err)
	}
	if !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("the refusal does not name the reason: %v", err)
	}

	// Control: the SAME bytes as a regular file in the same place load.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	write(t, link, map[string]any{"group_key": group, "key_package": map[string]any{"k": 1}})
	if _, _, err := loadShareForGroup(home, group, roster, myPub, 0); err != nil {
		t.Fatalf("a regular file in the same place must load: %v", err)
	}
}

// ---------------------------------------------------------------------------
// FIX 4 — /frost/commit and /frost/sign returned loadShareForCohort's error
// straight to the REMOTE PEER, so a peer learned this host's filesystem layout.
// The peer gets a generic reason; the path detail stays in the LOCAL log.

// item3Log is a log sink safe to read from the test goroutine while an
// httptest handler goroutine writes to it.
type item3Log struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *item3Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *item3Log) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// item3CaptureLog redirects the standard logger for the duration of fn and
// returns everything it wrote. No test in this package uses t.Parallel, so the
// global swap is safe here.
func item3CaptureLog(fn func()) string {
	sink := &item3Log{}
	prev := log.Writer()
	log.SetOutput(sink)
	defer log.SetOutput(prev)
	fn()
	return sink.String()
}

func TestItem3FollowupPeerIsNotToldOurPaths(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	k1, k2 := item3SortedKeys(t)
	gk := "02" + strings.Repeat("77", 32)

	ss := &frostSessions{m: map[string]frostSession{}}
	p1 := item3NewPeer(t, app, ss, k1, 1)
	p2 := item3NewPeer(t, app, ss, k2, 2)
	// Deliberately NO share in either peer's home: the round reaches
	// loadShareForCohort and fails there, which is the fault under test.

	app.st.Params.GroupKey = gk
	app.st.Params.Threshold = 2
	app.st.Params.Validators = []ValidatorKey{
		{Pubkey: p1.pub, Name: "v1", Index: 1},
		{Pubkey: p2.pub, Name: "v2", Index: 2},
	}
	app.st.Params.Cohorts = []Cohort{{
		ID: "cohort-2",
		Members: []ValidatorKey{
			{Pubkey: p1.pub, Name: "v1", Index: 1},
			{Pubkey: p2.pub, Name: "v2", Index: 2},
		},
		Threshold: 2, Max: 2, GroupKey: gk, Mint: mintBundleOf(app.st.Params),
	}}
	app.st.Bids[bidEv.ID].Cohort = "cohort-2"
	finalize(t, app, 12, tNow+2)

	rc := item3Coordinator(t, app, k1, p1, p2)
	var code int
	var res releaseResult
	logged := item3CaptureLog(func() {
		code, res = rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-2"})
	})

	if code == 200 {
		t.Fatalf("a round with no share must not produce a signature (code %d)", code)
	}
	// The peer-facing refusal must not carry our filesystem layout.
	for _, p := range []*item3Peer{p1, p2} {
		if strings.Contains(res.Error, p.home) {
			t.Fatalf("the peer-facing refusal leaked this host's path %s: %q", p.home, res.Error)
		}
	}
	if !strings.Contains(res.Error, "the validator cannot use its share for this cohort") {
		t.Fatalf("the peer must get the generic reason: %q", res.Error)
	}
	// And the operator's diagnostic is NOT lost: it is in the local log.
	if !strings.Contains(logged, "refuse /frost/commit") {
		t.Fatalf("the local log carries no refusal for the share fault: %q", logged)
	}
	if !strings.Contains(logged, filepath.Join(p1.home, "config", "cohorts")) {
		t.Fatalf("the local log lost the path detail: %q", logged)
	}
}

// writeRaw writes bytes verbatim, for the corrupt fixtures above.
func writeRaw(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
