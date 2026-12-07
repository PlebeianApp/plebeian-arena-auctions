package main

// RULING-2026-12-06 acceptance tests: validator-driven FIPS admission.
//
// THE NEGATIVE IS THE SECURITY PROPERTY. A pairing request naming an npub that
// no committed fact accepts must not reach the ACL, and a request naming a
// DIFFERENT npub for an accepted member must be ignored in favour of the
// committed one. The positive tests only prove the mechanism works; the
// negative tests prove the mechanism cannot be driven by the caller.
//
// The whole file references types and fields that do not exist before the
// change (FIPSMesh, FIPSAdmissionStatus, ValidatorKey.FIPSNpub), so before the
// implementation it fails to COMPILE. That is stated as compile-level evidence,
// not as behavioural evidence.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	abci "github.com/cometbft/cometbft/abci/types"
)

// fipsTestNPub makes a real npub: a secp256k1 x-only point encoded as bech32,
// the exact form fipsctl and peers.allow consume.
func fipsTestNPub(t *testing.T) string {
	t.Helper()
	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	npub, err := EncodeFIPSPubkey(schnorr.SerializePubKey(sk.PubKey()))
	if err != nil {
		t.Fatal(err)
	}
	return npub
}

// fipsTestKeyHex makes the hex form a pairing message carries.
func fipsTestKeyHex(t *testing.T, npub string) string {
	t.Helper()
	raw, err := decodeFIPSPubkey(npub)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// fakeFIPS is the fipsctl double: it answers `acl show` from a mutable mode and
// `probe` from a per-npub verdict, and records every invocation so a test can
// assert that a refusal did not even try to write.
type fakeFIPS struct {
	allowAll    bool
	defaultDeny string
	enforce     bool
	probeOK     map[string]bool
	// probePartial marks a peer that IS reachable but whose round-trip missed
	// fipsctl's budget: the tool exits NON-ZERO with "overall":"partial". It is
	// the case that used to be mis-read as a failure (see probe()).
	probePartial map[string]bool
	allowEntries []string
	calls        []string
	showErr      error
}

func newFakeFIPS() *fakeFIPS {
	return &fakeFIPS{defaultDeny: "deny", enforce: true, probeOK: map[string]bool{}, probePartial: map[string]bool{}}
}

func (f *fakeFIPS) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch strings.Join(args, " ") {
	case "acl show":
		if f.showErr != nil {
			return nil, f.showErr
		}
		return json.Marshal(map[string]any{
			"allow_all":          f.allowAll,
			"allow_entries":      f.allowEntries,
			"allow_file_entries": f.allowEntries,
			"default_decision":   f.defaultDeny,
			"enforcement_active": f.enforce,
		})
	}
	// `fipsctl probe --json <npub>`: args = ["probe", "--json", npub].
	//
	// The code reads the JSON form because the TOOL'S EXIT CODE DOES NOT MEAN
	// REACHABILITY: a live peer whose round-trip missed the budget exits
	// non-zero with "overall":"partial" while the session handshake completed
	// end to end. The fake models both shapes so a test can pin that.
	if len(args) == 3 && args[0] == "probe" && args[1] == "--json" {
		npub := args[2]
		switch {
		case f.probePartial[npub]:
			// Reachable, verdict `partial`, exit NON-ZERO.
			return []byte(`{"overall":"partial"}`), errors.New("exit status 1")
		case f.probeOK[npub]:
			return []byte(`{"overall":"ok"}`), nil
		default:
			return []byte(`{"overall":"failed"}`), nil
		}
	}
	return nil, fmt.Errorf("unexpected fipsctl command %q", strings.Join(args, " "))
}

// testMesh builds a FIPSMesh over a temp ACL whose fipsctl is the fake.
func testMesh(t *testing.T, f *fakeFIPS) (*FIPSMesh, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "peers.allow")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewFIPSMesh(path, "fipsctl")
	m.Run = f.run
	// The test host IS validator 1. Reconcile drops the member whose committed
	// index equals LocalIndex (a node cannot probe itself), so a roster fixture
	// that means "a peer is admitted" MUST give that peer an index other than 1.
	m.LocalIndex = 1
	return m, path
}

// readACL reads the ACL file's non-blank lines. A MISSING file is an empty ACL,
// not an error: "nothing is admitted" is the state of a host that has never
// admitted anyone, and several negatives assert exactly that.
func readACL(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func fipsParams(members ...ValidatorKey) Params {
	return Params{Threshold: 2, Validators: members}
}

// ---------------------------------------------------------------------------
// Committed state + admission digest.

func TestFIPSCommittedIdentityIsCoveredByAdmissionDigest(t *testing.T) {
	f := newMembershipFixture(t)
	c := f.defaultFactContent(t)
	npubA := fipsTestNPub(t)
	npubB := fipsTestNPub(t)
	c.Members[1].FIPSNpub = npubA
	// Re-sign the payload that now carries the identity: this is the round a
	// real roster runs.
	c.Approvals = f.approvalsFor(t, &c, f.roster...)
	if err := c.checkApprovals(f.state.Params.Roster()); err != nil {
		t.Fatalf("a fact whose members carry FIPS identities should be approved: %v", err)
	}
	digestA, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	// The submitter swaps the committed identity AFTER the approvals were
	// gathered. The digest must change and the approval set must be refused.
	c.Members[1].FIPSNpub = npubB
	digestB, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if string(digestA) == string(digestB) {
		t.Fatal("the admission digest does not cover the committed FIPS identity: a submitter can swap it")
	}
	err = c.checkApprovals(f.state.Params.Roster())
	if !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("a swapped FIPS identity was accepted: err = %v, want ErrMembershipApprovalIncomplete", err)
	}
}

func TestFIPSFactRefusesMalformedCommittedNPub(t *testing.T) {
	f := newMembershipFixture(t)
	_, c := f.fact(t, func(c *MembershipFactContent) {
		c.Members[1].FIPSNpub = "npub1notarealidentity"
	})
	if err := c.checkMembers(); !errors.Is(err, ErrMembershipBadMember) {
		t.Fatalf("a malformed committed FIPS identity was accepted: %v", err)
	}
}

func TestFIPSFactRefusesDuplicateCommittedNPub(t *testing.T) {
	f := newMembershipFixture(t)
	npub := fipsTestNPub(t)
	_, c := f.fact(t, func(c *MembershipFactContent) {
		c.Members[0].FIPSNpub = npub
		c.Members[1].FIPSNpub = npub
	})
	if err := c.checkMembers(); !errors.Is(err, ErrMembershipBadMember) {
		t.Fatalf("the same FIPS identity named by two members was accepted: %v", err)
	}
}

// ---------------------------------------------------------------------------
// THE NEGATIVE: caller-supplied identities are not authority.

func TestFIPSPairingRequestCannotAdmitUnacceptedNPub(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	m, path := testMesh(t, f)
	// The pairing request names a FIPS npub, but NO committed fact names the
	// requester. It must be refused by name and nothing may be written.
	req := PairRequest{RosterPubkey: strings.Repeat("ab", 32), FIPSPubkey: fipsTestKeyHex(t, npub)}
	if _, err := m.AdmitPairRequest(req, fipsParams()); !errors.Is(err, ErrFIPSNotAccepted) {
		t.Fatalf("err = %v, want ErrFIPSNotAccepted", err)
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("an unaccepted pairing request reached the ACL: %v", got)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "fipsctl probe") {
			t.Fatalf("an unaccepted request was probed/considered: %v", f.calls)
		}
	}
}

func TestFIPSPairingRequestUsesCommittedNPubNotMessageNPub(t *testing.T) {
	f := newFakeFIPS()
	committed := fipsTestNPub(t)
	attacker := fipsTestNPub(t)
	f.probeOK[committed] = true
	m, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("11", 32), Name: "v1", Index: 2, FIPSNpub: committed}
	req := PairRequest{RosterPubkey: member.Pubkey, FIPSPubkey: fipsTestKeyHex(t, attacker)}
	got, err := m.AdmitPairRequest(req, fipsParams(member))
	if err != nil {
		t.Fatalf("the committed member should be admitted: %v", err)
	}
	if !got.Admitted || !got.Joined {
		t.Fatalf("status = %+v, want admitted and joined", got)
	}
	entries := readACL(t, path)
	if len(entries) != 1 || entries[0] != committed {
		t.Fatalf("ACL = %v, want exactly the COMMITTED npub %s", entries, committed)
	}
	for _, e := range entries {
		if e == attacker {
			t.Fatal("the pairing message's npub was admitted instead of the committed one")
		}
	}
}

// ---------------------------------------------------------------------------
// Positive path + idempotency + default-deny.

func TestFIPSReconcileAdmitsAndConfirmsJoin(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	m, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("22", 32), Name: "v2", Index: 2, FIPSNpub: npub}
	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(status) != 1 || !status[0].Admitted || !status[0].Joined || status[0].Error != "" {
		t.Fatalf("status = %+v, want admitted+joined with no error", status)
	}
	if got := readACL(t, path); len(got) != 1 || got[0] != npub {
		t.Fatalf("ACL = %v, want [%s]", got, npub)
	}
	if f.allowAll || f.defaultDeny != "deny" || !f.enforce {
		t.Fatalf("default-deny was not preserved: allow_all=%v default=%q enforcement=%v", f.allowAll, f.defaultDeny, f.enforce)
	}
	// Default-deny is checked BEFORE the write and again AFTER it, and the
	// probe comes after both: the order is the security property.
	var shows, probes int
	for _, call := range f.calls {
		switch {
		case call == "fipsctl acl show":
			shows++
		case strings.HasPrefix(call, "fipsctl probe"):
			probes++
		}
	}
	if shows != 2 || probes != 1 {
		t.Fatalf("fipsctl calls = %v, want two `acl show` checks around one probe", f.calls)
	}
	if !strings.HasPrefix(f.calls[len(f.calls)-1], "fipsctl probe") {
		t.Fatalf("the probe did not follow the two default-deny checks: %v", f.calls)
	}
}

func TestFIPSReconcileIsIdempotent(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	m, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("33", 32), Name: "v3", Index: 2, FIPSNpub: npub}
	if _, err := m.Reconcile(fipsParams(member), m.nextReconcileGen()); err != nil {
		t.Fatalf("first reconcile: %v", err)
	}
	before := readACL(t, path)
	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	after := readACL(t, path)
	if len(before) != 1 || strings.Join(before, "|") != strings.Join(after, "|") {
		t.Fatalf("re-running the reconciliation changed the ACL: before %v after %v", before, after)
	}
	if len(status) != 1 || !status[0].Admitted || !status[0].Joined {
		t.Fatalf("status = %+v, want admitted+joined", status)
	}
}

func TestFIPSProbeFailureIsNamedAndRollsBack(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	// The fake refuses the probe: the member is admitted but never joined.
	m, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("44", 32), Name: "v4", Index: 2, FIPSNpub: npub}
	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if !errors.Is(err, ErrFIPSProbeFailed) {
		t.Fatalf("err = %v, want ErrFIPSProbeFailed", err)
	}
	if len(status) != 1 || status[0].Joined {
		t.Fatalf("a failed probe was reported as joined: %+v", status)
	}
	if status[0].Error == "" {
		t.Fatal("a failed probe produced no named error on the member status")
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("a probe failure left the just-added npub in the ACL: %v", got)
	}
}

func TestFIPSDefaultDenyRefusedBeforeAnyWrite(t *testing.T) {
	f := newFakeFIPS()
	f.allowAll = true // the mode a validator must never be able to create
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	m, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("55", 32), Name: "v5", Index: 2, FIPSNpub: npub}
	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if !errors.Is(err, ErrFIPSDefaultDenyViolated) {
		t.Fatalf("err = %v, want ErrFIPSDefaultDenyViolated", err)
	}
	if len(status) != 0 {
		t.Fatalf("status = %+v, want no member reported", status)
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("an ACL that is not default-deny was still written to: %v", got)
	}
}

func TestFIPSRemovalWithdrawsCommittedNPub(t *testing.T) {
	f := newFakeFIPS()
	kept, removed := fipsTestNPub(t), fipsTestNPub(t)
	f.probeOK[kept], f.probeOK[removed] = true, true
	m, path := testMesh(t, f)
	a := ValidatorKey{Pubkey: strings.Repeat("66", 32), Name: "a", Index: 2, FIPSNpub: kept}
	b := ValidatorKey{Pubkey: strings.Repeat("77", 32), Name: "b", Index: 3, FIPSNpub: removed}
	// The committed history: a cohort that had a AND b, and the current set
	// (repointed) that has only a. b must be withdrawn.
	key := newPoint(t)
	p := Params{
		Threshold:  1,
		GroupKey:   key,
		Validators: []ValidatorKey{a},
		Cohorts: []Cohort{
			{ID: "cohort-1", Members: []ValidatorKey{a, b}, Threshold: 2, Max: 2, GroupKey: key},
			{ID: "cohort-2", Members: []ValidatorKey{a}, Threshold: 1, Max: 1, GroupKey: key},
		},
	}
	// Seed the ACL with both, as a prior reconciliation would have left it.
	if err := os.WriteFile(path, []byte(kept+"\n"+removed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := m.Reconcile(p, m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := readACL(t, path)
	if len(got) != 1 || got[0] != kept {
		t.Fatalf("ACL = %v, want only the still-committed %s", got, kept)
	}
	for _, s := range status {
		if s.NPub == removed && (s.Admitted || s.Joined) {
			t.Fatalf("the removed member is still reported admitted/joined: %+v", s)
		}
	}
}

func TestFIPSAdmissionOnlyAfterCommittedFact(t *testing.T) {
	f := newMembershipFixture(t)
	npub := fipsTestNPub(t)
	c := f.defaultFactContent(t)
	c.Members[1].FIPSNpub = npub
	// The approvals must cover the identity in the payload they authorise.
	c.Approvals = f.approvalsFor(t, &c, f.roster...)
	ev, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], c, tNow)
	if err != nil {
		t.Fatal(err)
	}

	mesh, path := testMesh(t, newFakeFIPS())
	// BEFORE the fact commits: the joiner's roster key is named by a signed
	// pairing request, and its npub is the one the fact WOULD commit. Neither
	// is authority yet. The request must be refused and the ACL untouched.
	req := PairRequest{RosterPubkey: f.joiner, FIPSPubkey: fipsTestKeyHex(t, npub)}
	if _, err := mesh.AdmitPairRequest(req, f.state.Params); !errors.Is(err, ErrFIPSNotAccepted) {
		t.Fatalf("a pairing request before the fact was admitted: %v", err)
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("pre-acceptance request reached the ACL: %v", got)
	}

	// THE GATE: the fact commits.
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("commit the membership fact: %v", err)
	}
	fake := newFakeFIPS()
	fake.probeOK[npub] = true
	mesh, path = testMesh(t, fake)
	status, err := mesh.Reconcile(f.state.Params, mesh.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile after the fact: %v", err)
	}
	if len(status) != 1 || status[0].NPub != npub || !status[0].Admitted || !status[0].Joined {
		t.Fatalf("the committed member was not admitted/joined: %+v", status)
	}
	if got := readACL(t, path); len(got) != 1 || got[0] != npub {
		t.Fatalf("ACL = %v, want [%s]", got, npub)
	}
}

func TestFIPSCommitTriggersAdmissionWithoutOperator(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	mesh, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("cc", 32), Name: "v", Index: 2, FIPSNpub: npub}
	a := NewApp()
	a.st.Params = fipsParams(member)
	a.fips = mesh
	// No operator step: the block commits and the validator does the rest.
	if _, err := a.Commit(context.Background(), &abci.CommitRequest{}); err != nil {
		t.Fatalf("commit: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := readACL(t, path); len(got) == 1 && got[0] == npub {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Commit did not admit the committed npub; ACL = %v", readACL(t, path))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFIPSIdentityOmittedWhenUncommitted(t *testing.T) {
	b, err := json.Marshal(ValidatorKey{Pubkey: strings.Repeat("ab", 32), Name: "v1", Index: 1})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fipsNpub") {
		t.Fatalf("an empty committed FIPS identity changed the legacy encoding: %s", b)
	}
}

func TestFIPSReconcilePreservesOperatorLines(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	m, path := testMesh(t, f)
	// An operator comment and a hand-written, non-roster entry must survive:
	// the reconciler mutates only the npub it was given.
	if err := os.WriteFile(path, []byte("# operator note\nnpub1handwritten\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	member := ValidatorKey{Pubkey: strings.Repeat("aa", 32), Name: "v", Index: 2, FIPSNpub: npub}
	if _, err := m.Reconcile(fipsParams(member), m.nextReconcileGen()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got := readACL(t, path)
	if len(got) != 3 || got[0] != "# operator note" || got[1] != "npub1handwritten" || got[2] != npub {
		t.Fatalf("ACL = %v, want the comment, the operator entry and the committed npub", got)
	}
}

func TestFIPSLegacyRosterWithoutIdentitiesIsNoOp(t *testing.T) {
	f := newFakeFIPS()
	m, path := testMesh(t, f)
	status, err := m.Reconcile(fipsParams(ValidatorKey{Pubkey: strings.Repeat("88", 32), Name: "old", Index: 1}), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("a legacy roster with no FIPS identities must be a no-op: %v", err)
	}
	if len(status) != 0 {
		t.Fatalf("status = %+v, want none", status)
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("legacy roster wrote the ACL: %v", got)
	}
	if len(f.calls) != 0 {
		t.Fatalf("legacy roster ran fipsctl: %v", f.calls)
	}
}

func TestFIPSWriteFailureDoesNotWiden(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission-based write failure cannot be provoked as root")
	}
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	dir := t.TempDir()
	path := filepath.Join(dir, "peers.allow")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	m := NewFIPSMesh(path, "fipsctl")
	m.Run = f.run
	m.LocalIndex = 1 // the test host is validator 1 (no PreFile here, so no promotion)
	member := ValidatorKey{Pubkey: strings.Repeat("99", 32), Name: "v9", Index: 2, FIPSNpub: npub}
	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if !errors.Is(err, ErrFIPSACLWrite) {
		t.Fatalf("err = %v, want ErrFIPSACLWrite", err)
	}
	for _, st := range status {
		if st.Admitted || st.Joined {
			t.Fatalf("a failed write reported success: %+v", st)
		}
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("a failed write changed the ACL: %v", got)
	}
}

// ---------------------------------------------------------------------------
// The probe verdict (adversarial review, 2026-12-07).

// TestFIPSProbePartialIsReachableNotWithdrawn pins the bug the review found.
//
// `fipsctl probe` exits NON-ZERO for a genuinely REACHABLE peer whose
// round-trip missed the tool's budget -- its own text says "overall partial ...
// The endpoint IS reachable: the session handshake completed end to end ...
// Only the round-trip measurement did not land inside the budget." The first
// implementation mapped ANY non-zero exit to ErrFIPSProbeFailed, so a live
// joiner was reported NOT joined and Reconcile then WITHDREW the entry it had
// just added -- with no retry until a restart, because the Commit hook is gated
// on a roster fingerprint. That is a false negative on the one path this file
// exists to make true, and it pushed the operator toward the forbidden
// remediation (hand-editing the mesh) the ruling exists to remove.
func TestFIPSProbePartialIsReachableNotWithdrawn(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probePartial[npub] = true // reachable, but the RTT missed the budget
	m, path := testMesh(t, f)
	member := ValidatorKey{Pubkey: strings.Repeat("33", 32), Name: "v3", Index: 2, FIPSNpub: npub}

	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(status) != 1 || !status[0].Admitted || !status[0].Joined {
		t.Fatalf("a REACHABLE peer with verdict `partial` must be admitted AND joined, got %+v", status)
	}
	if status[0].Error != "" {
		t.Fatalf("verdict `partial` must not be reported as an error, got %q", status[0].Error)
	}
	if got := readACL(t, path); len(got) != 1 || got[0] != npub {
		t.Fatalf("the entry was WITHDRAWN despite the peer being reachable: ACL = %v, want [%s]", got, npub)
	}
}

// TestFIPSProbeFailedVerdictIsNotJoined is the other half: the tool's own
// `failed` verdict must still be a named failure and must still withdraw, so
// the fix above cannot be read as "never fail".
func TestFIPSProbeFailedVerdictIsNotJoined(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	m, path := testMesh(t, f) // probeOK and probePartial both unset -> "failed"
	member := ValidatorKey{Pubkey: strings.Repeat("44", 32), Name: "v4", Index: 2, FIPSNpub: npub}

	// The failure surfaces as a RETURNED, NAMED error (that is the shape the
	// existing rollback test pins), not as a status field -- so assert on the
	// error, and separately that the ACL was left empty.
	_, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if err == nil {
		t.Fatal("verdict `failed` must be a NAMED failure, not a silent success")
	}
	if !errors.Is(err, ErrFIPSProbeFailed) {
		t.Fatalf("want ErrFIPSProbeFailed, got %v", err)
	}
	if got := readACL(t, path); len(got) != 0 {
		t.Fatalf("a failed probe must leave no entry, got %v", got)
	}
}

// ---------------------------------------------------------------------------
// THE LOCAL MEMBER IS NEVER ADMITTED (self-admission defect).

// TestFIPSReconcileNeverAdmitsProbesOrWritesTheLocalMember is the regression for
// the self-admission defect. peers.allow is the OTHER roster members (docs/
// FIPS.md), and a node cannot open a FIPS session to itself: `fipsctl probe
// <own npub>` exits 1 with "cannot probe this node". Admitting the local member
// therefore failed the probe on EVERY reconcile -- a permanently-true
// needsProbe, a false "NOT joined" in the log, a joined:false row in /status,
// and an npub written to the ACL and removed again within the same run. The
// committed roster here names BOTH this node and a peer, so the local member
// must be dropped before it can be admitted, promoted or probed.
func TestFIPSReconcileNeverAdmitsProbesOrWritesTheLocalMember(t *testing.T) {
	f := newFakeFIPS()
	selfNPub := fipsTestNPub(t)
	peerNPub := fipsTestNPub(t)
	f.probeOK[peerNPub] = true
	m, path := testMesh(t, f) // LocalIndex == 1: this host IS validator 1
	self := ValidatorKey{Pubkey: strings.Repeat("01", 32), Name: "self", Index: 1, FIPSNpub: selfNPub}
	peer := ValidatorKey{Pubkey: strings.Repeat("02", 32), Name: "peer", Index: 2, FIPSNpub: peerNPub}

	status, err := m.Reconcile(fipsParams(self, peer), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	// Exactly the PEER is reported, admitted and joined; the local member is not.
	if len(status) != 1 || status[0].NPub != peerNPub || !status[0].Admitted || !status[0].Joined {
		t.Fatalf("status = %+v, want exactly the PEER admitted and joined", status)
	}
	got := readACL(t, path)
	if len(got) != 1 || got[0] != peerNPub {
		t.Fatalf("ACL = %v, want exactly the peer npub %s", got, peerNPub)
	}
	for _, e := range got {
		if e == selfNPub {
			t.Fatal("the LOCAL npub reached peers.allow")
		}
	}
	// The local npub is NEVER probed -- `fipsctl probe <own npub>` can only fail.
	probedPeer := false
	for _, call := range f.calls {
		if strings.Contains(call, selfNPub) {
			t.Fatalf("the LOCAL npub was probed or written: %v", f.calls)
		}
		if strings.Contains(call, peerNPub) {
			probedPeer = true
		}
	}
	if !probedPeer {
		t.Fatalf("the peer was never probed: %v", f.calls)
	}
}

// TestFIPSReconcileWithUnknownLocalIndexDropsNothing pins the guard on the
// self-exclusion: a process that never learned its own validator number
// (LocalIndex == 0) must not silently drop anything. The member at index 0 is
// admitted and probed exactly as before, because "index 0" does not identify
// this host.
func TestFIPSReconcileWithUnknownLocalIndexDropsNothing(t *testing.T) {
	f := newFakeFIPS()
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	path := filepath.Join(t.TempDir(), "peers.allow")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewFIPSMesh(path, "fipsctl")
	m.Run = f.run
	// LocalIndex is deliberately left at 0: this process never learned its own
	// number, so the filter must not run at all.
	member := ValidatorKey{Pubkey: strings.Repeat("03", 32), Name: "v0", Index: 0, FIPSNpub: npub}
	status, err := m.Reconcile(fipsParams(member), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if len(status) != 1 || status[0].NPub != npub || !status[0].Admitted || !status[0].Joined {
		t.Fatalf("status = %+v, want the index-0 member admitted and joined (nothing dropped)", status)
	}
	if got := readACL(t, path); len(got) != 1 || got[0] != npub {
		t.Fatalf("ACL = %v, want [%s]", got, npub)
	}
}

// ---------------------------------------------------------------------------
// ORDERING (adversarial review m2, 2026-12-07).

// TestFIPSStaleReconcileCannotReAddWithdrawnNPub is the ordering proof.
//
// THE DEFECT. Commit launches one reconcile per committed-roster change with no
// ordering token, and Reconcile holds its lock for SECONDS while it probes a
// peer (the probe is an exec). mu serialises runs but does not ORDER them, so
// the run launched for an OLDER roster can reach the lock LAST and reconcile
// against an older Params -- RE-ADDING an npub a NEWER committed roster had just
// WITHDRAWN. That widens the mesh beyond the committed roster, which is exactly
// the property RULING §3/§5 exist to guarantee.
//
// THE TWO ORDERS ARE DISTINGUISHED, and that is what makes this evidence. The
// beforeReconcileLock seam PARKS the older run BEFORE it can take the lock, so
// the newer run executes FIRST and withdraws b; only then is the older run let
// in, and it MUST be discarded. A test that let the two race would pass in
// either order and would prove nothing about the guard.
func TestFIPSStaleReconcileCannotReAddWithdrawnNPub(t *testing.T) {
	f := newFakeFIPS()
	kept, removed := fipsTestNPub(t), fipsTestNPub(t)
	f.probeOK[kept], f.probeOK[removed] = true, true
	m, path := testMesh(t, f)
	a := ValidatorKey{Pubkey: strings.Repeat("66", 32), Name: "a", Index: 2, FIPSNpub: kept}
	b := ValidatorKey{Pubkey: strings.Repeat("77", 32), Name: "b", Index: 3, FIPSNpub: removed}
	key := newPoint(t)
	// Roster N (older): a and b. Roster N+1 (newer, committed): a only, so b is
	// on the WITHDRAW list (a superseded cohort still names it).
	older := Params{
		Threshold: 2, GroupKey: key, Validators: []ValidatorKey{a, b},
		Cohorts: []Cohort{{ID: "cohort-1", Members: []ValidatorKey{a, b}, Threshold: 2, Max: 2, GroupKey: key}},
	}
	newer := Params{
		Threshold: 1, GroupKey: key, Validators: []ValidatorKey{a},
		Cohorts: []Cohort{
			{ID: "cohort-1", Members: []ValidatorKey{a, b}, Threshold: 2, Max: 2, GroupKey: key},
			{ID: "cohort-2", Members: []ValidatorKey{a}, Threshold: 1, Max: 1, GroupKey: key},
		},
	}
	// A prior reconciliation left BOTH in the ACL.
	if err := os.WriteFile(path, []byte(kept+"\n"+removed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The LAUNCH order: roster N first, roster N+1 second. The launch site (not
	// the goroutine) allocates the tokens, so they record that order.
	genOlder := m.nextReconcileGen()
	genNewer := m.nextReconcileGen()

	parked := make(chan struct{})
	release := make(chan struct{})
	// PARK the older run BEFORE it takes the lock, so the newer run -- the one
	// that withdraws b -- executes FIRST. That is the order the defect needs and
	// the order the guard must neutralise.
	m.beforeReconcileLock = func(gen uint64) {
		if gen == genOlder {
			close(parked)
			<-release
		}
	}

	var wg sync.WaitGroup
	var olderErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, olderErr = m.Reconcile(older, genOlder)
	}()
	<-parked // the older run is parked before the lock; it holds nothing

	// THE NEWER ROSTER'S RUN EXECUTES FIRST: b is withdrawn.
	if _, err := m.Reconcile(newer, genNewer); err != nil {
		t.Fatalf("the newer roster's reconcile: %v", err)
	}
	if got := readACL(t, path); len(got) != 1 || got[0] != kept {
		t.Fatalf("the newer roster did not withdraw b: ACL = %v, want [%s]", got, kept)
	}

	// Now let the OLDER run in. It must be DISCARDED, never silently successful.
	close(release)
	wg.Wait()

	// THE SECURITY PROPERTY FIRST: the withdrawn npub must NOT be back.
	if got := readACL(t, path); len(got) != 1 || got[0] != kept {
		t.Fatalf("the stale run RE-ADDED the withdrawn npub: ACL = %v, want [%s]", got, kept)
	}
	// ...and the discard is NAMED, with both generations, so it is visible in
	// the node log rather than silent.
	if !errors.Is(olderErr, ErrFIPSReconcileStale) {
		t.Fatalf("the older run was not discarded: err = %v, want ErrFIPSReconcileStale", olderErr)
	}
	if olderErr == nil || !strings.Contains(olderErr.Error(), "generation") {
		t.Fatalf("the discard does not name the generations: %v", olderErr)
	}
}
