package main

// RULING-2026-12-06 §10 acceptance tests: the PORT-SCOPED, TIME-BOXED
// PRE-ADMISSION for the FROST ceremony, and the two properties that make it
// safe.
//
// (1) IT IS NOT ADMISSION. A pre-admission opens ONE port to ONE peer for one
//     window. The member is NOT joined, has NO signing authority and stands in
//     NO committed state; the only thing that promotes it to a full entry is the
//     committed membership fact.
// (2) IT IS BOUNDED. It expires (and is revoked), or it is revoked immediately
//     on failure/abandonment, or it is promoted. There is no fourth outcome,
//     and no error path widens anything.
//
// The port scoping is the whole reason Option B is safe: the FIPS ACL grants the
// PEER (`/etc/fips/peers.allow`, one npub per line) while the firewall drop-in
// (`/etc/fips/fips.d/peer-<x>.nft`) grants PORTS (`ip6 saddr <derived>/128 tcp
// dport <p> accept`). Admitting the npub while opening only the ceremony port
// therefore leaves the node's mesh HTTP port (7101) CLOSED to that peer — which
// is what removes the unauthenticated `/state` and `/bid` read (including the
// Cashu `Proofs` those routes serve).
//
// THE FAKE IS A FAKE OF THE HELPER, NOT OF THE CODE UNDER TEST. `fips-allow-peer`
// is a single-purpose root helper whose observable behaviour is two files; the
// double below writes exactly those two files, so a test can read what the real
// system would have left behind. The derived mesh address is the fake's own
// deterministic function; only the SHAPE of the dropping-in matters here.
//
// This file references types and methods that do not exist before the change
// (PreAdmissionRequest, FIPSPreAdmissionStatus, PreAdmitForCeremony,
// RevokePreAdmission, ReapExpiredPreAdmissions, MarkCeremonySucceeded,
// PreAdmissions, fullMemberPorts), so before the implementation it fails to
// COMPILE. That is stated as compile-level evidence, not behavioural evidence.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// ---------------------------------------------------------------------------
// The `fips-allow-peer` double.

// fakeAllowPeer models the helper's observable behaviour over a temp dir: append
// one validated npub to the ACL, write ONE per-peer drop-in holding one accept
// line per port given, and remove both on --revoke. It refuses to be called with
// anything the real helper would refuse (a non-npub, a bad port), so a bug in
// the caller that would have been caught by the helper is caught here too.
type fakeAllowPeer struct {
	dir    string // the fips.d directory
	acl    string // peers.allow
	calls  [][]string
	failOn string // when set, a call whose first argument (after flags) is this npub fails
}

func newFakeAllowPeer(t *testing.T) *fakeAllowPeer {
	t.Helper()
	dir := t.TempDir()
	return &fakeAllowPeer{dir: filepath.Join(dir, "fips.d"), acl: filepath.Join(dir, "peers.allow")}
}

func (f *fakeAllowPeer) run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	// The real helper runs under `sudo -n`; the double models that by
	// stripping the sudo prefix, so the ASSERTION on the argv stays exact.
	args = append([]string(nil), args...)
	if len(args) >= 2 && args[0] == "-n" {
		args = args[2:]
	}
	revoke := false
	var rest []string
	for _, a := range args {
		if a == "--revoke" {
			revoke = true
			continue
		}
		rest = append(rest, a)
	}
	if len(rest) == 0 {
		return nil, errors.New("fips-allow-peer: no npub")
	}
	npub, ports := rest[0], rest[1:]
	if !strings.HasPrefix(npub, "npub1") {
		return nil, fmt.Errorf("fips-allow-peer: not an npub: %q", npub)
	}
	if f.failOn != "" && f.failOn == npub {
		return nil, errors.New("fips-allow-peer: simulated failure")
	}
	if !revoke && len(ports) == 0 {
		return nil, errors.New("fips-allow-peer: no ports given — nothing would be opened")
	}
	if revoke && len(ports) != 0 {
		return nil, errors.New("fips-allow-peer: --revoke takes no ports")
	}
	for _, p := range ports {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("fips-allow-peer: not a port: %q", p)
		}
	}
	if err := os.MkdirAll(f.dir, 0o755); err != nil {
		return nil, err
	}
	dropIn := filepath.Join(f.dir, "peer-"+shortAddr(fakeDerivedAddr(npub))+".nft")
	if revoke {
		if err := removeLine(f.acl, npub); err != nil {
			return nil, err
		}
		if err := os.Remove(dropIn); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return []byte("revoked"), nil
	}
	if err := appendLine(f.acl, npub); err != nil {
		return nil, err
	}
	body := fmt.Sprintf("# %s — opened by fips-allow-peer\n#   %s\n", dropIn, npub)
	for _, p := range ports {
		body += fmt.Sprintf("ip6 saddr %s/128 tcp dport %s accept\n", fakeDerivedAddr(npub), p)
	}
	body += "# everything else arriving on fips0 is dropped by the fips.nft baseline.\n"
	if err := os.WriteFile(dropIn, []byte(body), 0o644); err != nil {
		return nil, err
	}
	return []byte("ok"), nil
}

// fakeDerivedAddr is the fake's deterministic stand-in for `fipsctl address`.
// The real derivation is the daemon's; the tests only need a value that is a
// function of the key, so two npubs never collide.
func fakeDerivedAddr(npub string) string {
	sum := sha256.Sum256([]byte("fake-derived|" + npub))
	h := hex.EncodeToString(sum[:16])
	parts := make([]string, 0, 8)
	for i := 0; i < 32; i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, ":")
}

func shortAddr(addr string) string {
	s := strings.ReplaceAll(addr, ":", "")
	if len(s) > 12 {
		s = s[:12]
	}
	return s
}

func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "%s\n", line)
	return err
}

func removeLine(path, line string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var keep []string
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if strings.TrimSpace(l) != line {
			keep = append(keep, l)
		}
	}
	body := ""
	if len(keep) > 0 {
		body = strings.Join(keep, "\n") + "\n"
	}
	return os.WriteFile(path, []byte(body), 0o640)
}

// reachablePorts answers the question the acceptance criteria actually ask:
// which ports can this npub reach on this host? The per-peer drop-in is the
// complete per-port authority for that source, and the fips.nft baseline drops
// everything else arriving on fips0 — so this is the port set, by construction.
func reachablePorts(t *testing.T, f *fakeAllowPeer, npub string) []int {
	t.Helper()
	path := filepath.Join(f.dir, "peer-"+shortAddr(fakeDerivedAddr(npub))+".nft")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	prefix := "ip6 saddr " + fakeDerivedAddr(npub) + "/128 tcp dport "
	var out []int
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, " accept") {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(line, prefix), " accept"))
		if err != nil {
			t.Fatalf("unparseable drop-in line %q", line)
		}
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

// ---------------------------------------------------------------------------
// Wiring helpers.

// dualRunner answers `fipsctl acl show` / `fipsctl probe` from the mode double
// and every other command from the helper double, so one FIPSMesh can be driven
// the way production drives it: two different privileged tools, one seam.
type dualRunner struct {
	fips   *fakeFIPS
	helper *fakeAllowPeer
}

func (d *dualRunner) run(name string, args ...string) ([]byte, error) {
	if name == "fipsctl" {
		return d.fips.run(name, args...)
	}
	return d.helper.run(name, args...)
}

// preAdmitMesh returns a FIPSMesh over the helper double and the mode double,
// with a record file in the same temp dir. LocalIndex is 1: the test host IS
// validator 1, so a promotion must open THIS host's own listeners (7101/26656),
// never a promoted member's index-N slots. Reconcile also drops the member whose
// committed index equals LocalIndex (a node cannot probe itself), so a roster
// fixture that means "a peer is admitted/promoted" MUST use an index other than 1.
func preAdmitMesh(t *testing.T, f *fakeFIPS, h *fakeAllowPeer) (*FIPSMesh, string) {
	t.Helper()
	m := NewFIPSMesh(h.acl, "fipsctl")
	m.AllowPeer = "/usr/local/sbin/fips-allow-peer"
	m.PreFile = filepath.Join(filepath.Dir(h.acl), "fips_preadmissions.json")
	m.LocalIndex = 1
	m.Run = (&dualRunner{fips: f, helper: h}).run
	return m, h.acl
}

func helperCalls(h *fakeAllowPeer) [][]string {
	out := make([][]string, 0, len(h.calls))
	for _, c := range h.calls {
		if !strings.HasPrefix(c[0], "fipsctl") {
			out = append(out, c)
		}
	}
	return out
}

// preAdmitOpts is the shape the caller (the pairing CLI) uses.
func preAdmitReq(npub string, port int, window time.Duration) PreAdmissionRequest {
	return PreAdmissionRequest{
		NPub:         npub,
		Name:         "joiner",
		MemberPubkey: strings.Repeat("ab", 32),
		Port:         port,
		Window:       window,
		Why:          "pair-accept request " + strings.Repeat("cd", 32),
	}
}

// ---------------------------------------------------------------------------
// §10.2 (1) PORT-SCOPED — and the NEGATIVE that is the point of it.

func TestFIPSPreAdmitOpensOnlyTheCeremonyPort(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)

	st, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute))
	if err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	if st.Revoked || st.Promoted || st.CeremonySucceeded {
		t.Fatalf("a fresh pre-admission is not revoked/promoted/ceremony-proven: %+v", st)
	}

	// The npub IS in the ACL: the peer is admitted at the peer level...
	entries := readACL(t, acl)
	if len(entries) != 1 || entries[0] != npub {
		t.Fatalf("ACL = %v, want exactly the admitted npub", entries)
	}
	// ...and the ONLY port open to it is the ceremony port.
	got := reachablePorts(t, h, npub)
	if len(got) != 1 || got[0] != 7201 {
		t.Fatalf("ports reachable from the pre-admitted peer = %v, want exactly [7201]", got)
	}
	for _, p := range got {
		if p == 7101 {
			t.Fatal("THE NODE'S MESH HTTP PORT IS OPEN TO A PRE-ADMITTED PEER: /state and /bid (incl. Cashu Proofs) are readable")
		}
	}
	// The helper is what wrote it, and it was asked for exactly one port.
	calls := helperCalls(h)
	if len(calls) != 1 {
		t.Fatalf("helper calls = %v, want one", calls)
	}
	want := []string{"/usr/local/sbin/fips-allow-peer", npub, "7201"}
	if strings.Join(calls[0], "|") != strings.Join(want, "|") {
		t.Fatalf("helper call = %v, want %v (one npub, ONE port, nothing else)", calls[0], want)
	}
}

// The pre-admission must not reach the node's OWN committed-state view: it is
// not a member, it is not joined, and it holds no signing authority.
func TestFIPSPreAdmitGrantsNoJoinAndNoSigningAuthority(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _ := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)
	committed := ValidatorKey{Pubkey: strings.Repeat("11", 32), Name: "v1", Index: 2, FIPSNpub: fipsTestNPub(t)}
	f.probeOK[committed.FIPSNpub] = true

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// The committed reconciliation still reports exactly the committed member —
	// the pre-admission is not part of it.
	status, err := m.Reconcile(fipsParams(committed), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	for _, st := range status {
		if st.NPub == npub {
			t.Fatalf("a pre-admitted npub appeared as a committed member: %+v", st)
		}
	}
	// No probe was ever run for it, so nothing can have marked it joined.
	for _, call := range f.calls {
		if strings.Contains(call, npub) {
			t.Fatalf("a pre-admitted npub was probed (that is how \"joined\" is set): %v", f.calls)
		}
	}
	// And /status keeps the two in SEPARATE sections.
	snap := m.Snapshot()
	pre, ok := snap["preAdmissions"].([]FIPSPreAdmissionStatus)
	if !ok || len(pre) != 1 || pre[0].NPub != npub {
		t.Fatalf("snapshot preAdmissions = %#v, want the one pre-admission", snap["preAdmissions"])
	}
	if pre[0].CeremonySucceeded {
		t.Fatalf("a pre-admission with no ceremony yet claims the transport proof: %+v", pre[0])
	}
	members, _ := snap["members"].([]FIPSAdmissionStatus)
	for _, st := range members {
		if st.NPub == npub {
			t.Fatal("the pre-admitted npub is in the COMMITTED members section of /status")
		}
	}
}

// ---------------------------------------------------------------------------
// §10.2 (2) TIME-BOXED — expiry revokes, and only expiry revokes.

func TestFIPSPreAdmitRevokesOnExpiry(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// Inside the window: a reap changes nothing.
	if got := m.ReapExpiredPreAdmissions(time.Now().Add(time.Minute)); len(got) != 0 {
		t.Fatalf("an unexpired pre-admission was reaped: %+v", got)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 {
		t.Fatalf("ports inside the window = %v, want the ceremony port", ports)
	}
	// Past the window: REVOKED — the ACL line and the drop-in are gone.
	reaped := m.ReapExpiredPreAdmissions(time.Now().Add(4 * time.Minute))
	if len(reaped) != 1 || !reaped[0].Revoked || reaped[0].NPub != npub {
		t.Fatalf("reap status = %+v, want one revoked entry", reaped)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("an expired pre-admission is still in the ACL: %v", got)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("an expired pre-admission still has open ports: %v", ports)
	}
	if got := m.PreAdmissions(); len(got) != 0 {
		t.Fatalf("an expired pre-admission is still recorded: %+v", got)
	}
	// The window is bounded by the caller: a window over the ceiling is refused
	// rather than silently honoured.
	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 24*time.Hour)); !errors.Is(err, ErrFIPSPreAdmissionRefused) {
		t.Fatalf("a pre-admission beyond the ceiling was accepted: %v", err)
	}
}

// ---------------------------------------------------------------------------
// §10.2 (3) AUTO-REVOKED ON FAILURE — immediately, not at the timer.

func TestFIPSPreAdmitRevokesImmediatelyOnFailure(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// The ceremony failed. The caller says so; the entry goes NOW, with the
	// timer still hours away.
	if err := m.RevokePreAdmission(npub, "the ceremony failed"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("a failed ceremony left the npub admitted: %v", got)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("a failed ceremony left ports open: %v", ports)
	}
	// Revoking twice is not an error and does not touch anything else.
	if err := m.RevokePreAdmission(npub, "again"); err != nil {
		t.Fatalf("a second revoke must be a no-op, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// §10.2 (4) THE FACT PROMOTES — and NOTHING ELSE does.

func TestFIPSPreAdmitIsPromotedOnlyByTheCommittedFact(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _ := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// (a) A PAIRING REQUEST that names this npub is NOT the fact: it must not
	//     promote, and must not even be able to (the roster does not name it).
	if _, err := m.AdmitPairRequest(PairRequest{RosterPubkey: strings.Repeat("ab", 32), FIPSPubkey: fipsTestKeyHex(t, npub)}, fipsParams()); !errors.Is(err, ErrFIPSNotAccepted) {
		t.Fatalf("a pairing request was treated as authority: %v", err)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("a pairing request widened the pre-admission: %v", ports)
	}
	// (b) A COMMITTED ROSTER THAT DOES NOT NAME IT: same — no promotion.
	member := ValidatorKey{Pubkey: strings.Repeat("11", 32), Name: "v1", Index: 2, FIPSNpub: fipsTestNPub(t)}
	f.probeOK[member.FIPSNpub] = true
	if _, err := m.Reconcile(fipsParams(member), m.nextReconcileGen()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("a roster that does not name the peer widened it: %v", ports)
	}
	if got := m.PreAdmissions(); len(got) != 1 || got[0].Promoted {
		t.Fatalf("pre-admissions = %+v, want the untouched entry", got)
	}
	// (c) THE FACT COMMITS: the committed roster names the npub at index 2, so
	//     the temporary entry becomes FULL — and the ports are THIS HOST's own
	//     listeners (local index 1), NOT the member's index-2 slots: the drop-in
	//     is (this host, peer source)-scoped, so its dports are what THIS host
	//     binds. The record is gone.
	promoted := ValidatorKey{Pubkey: strings.Repeat("ab", 32), Name: "joiner", Index: 2, FIPSNpub: npub}
	status, err := m.Reconcile(fipsParams(member, promoted), m.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile after the fact: %v", err)
	}
	want, err := fullMemberPorts(1) // THIS host's index, not the member's
	if err != nil {
		t.Fatal(err)
	}
	got := reachablePorts(t, h, npub)
	if strings.Trim(fmt.Sprint(got), "[]") != strings.Trim(fmt.Sprint(want), "[]") {
		t.Fatalf("ports after the fact = %v, want THIS host's own set %v", got, want)
	}
	// A set derived from the MEMBER's index would be ports this host has no
	// listener on — the silent chain-blocking defect this fixes.
	if peerPorts, _ := fullMemberPorts(promoted.Index); len(peerPorts) > 0 && fmt.Sprint(got) == fmt.Sprint(peerPorts) {
		t.Fatalf("the promoted set is the MEMBER's ports %v, not this host's %v", peerPorts, want)
	}
	joined := false
	for _, st := range status {
		if st.NPub == npub && st.Joined {
			joined = true
		}
	}
	if !joined {
		t.Fatalf("the committed member was not reported joined: %+v", status)
	}
	if left := m.PreAdmissions(); len(left) != 0 {
		t.Fatalf("a promoted pre-admission is still recorded as temporary: %+v", left)
	}
}

// ---------------------------------------------------------------------------
// §10.2 (8) DEFAULT-DENY PRESERVED, before/during/after.

func TestFIPSPreAdmitDefaultDenyRefusedBeforeAnyWrite(t *testing.T) {
	f := newFakeFIPS()
	f.allowAll = true // the mode a validator must never be able to create
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, time.Minute)); !errors.Is(err, ErrFIPSDefaultDenyViolated) {
		t.Fatalf("err = %v, want ErrFIPSDefaultDenyViolated", err)
	}
	if calls := helperCalls(h); len(calls) != 0 {
		t.Fatalf("the helper ran against a mesh that is not default-deny: %v", calls)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("a non-default-deny mesh was written to: %v", got)
	}
	if got := m.PreAdmissions(); len(got) != 0 {
		t.Fatalf("a refused pre-admission left a record: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// §10.2 (6)/(7) + §8 — the privilege, the refusals, and the transport proof.

// The exact privilege grant: ONE command, ONE npub, ONE port, no shell, no
// argument the caller can turn into something else.
func TestFIPSPreAdmitUsesTheNarrowPrivilege(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _ := preAdmitMesh(t, f, h)
	m.Sudo = true // the deployed validator is not root
	npub := fipsTestNPub(t)

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	calls := helperCalls(h)
	if len(calls) != 1 {
		t.Fatalf("helper calls = %v", calls)
	}
	want := []string{"sudo", "-n", "/usr/local/sbin/fips-allow-peer", npub, "7201"}
	if strings.Join(calls[0], "|") != strings.Join(want, "|") {
		t.Fatalf("call = %v, want %v", calls[0], want)
	}
	// Revocation uses the SAME helper with --revoke: the validator never edits
	// the ACL or the drop-in itself, so the two halves cannot disagree.
	if err := m.RevokePreAdmission(npub, "done"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	calls = helperCalls(h)
	wantRevoke := []string{"sudo", "-n", "/usr/local/sbin/fips-allow-peer", "--revoke", npub}
	if strings.Join(calls[len(calls)-1], "|") != strings.Join(wantRevoke, "|") {
		t.Fatalf("revoke call = %v, want %v", calls[len(calls)-1], wantRevoke)
	}
}

func TestFIPSPreAdmitRefusesUnvalidatedInput(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)

	// A malformed identity: refused by name, nothing written.
	if _, err := m.PreAdmitForCeremony(preAdmitReq("npub1notarealidentity", 7201, time.Minute)); !errors.Is(err, ErrFIPSPreAdmissionRefused) {
		t.Fatalf("a malformed npub was pre-admitted: %v", err)
	}
	// A port outside the range: refused by name, nothing written.
	good := fipsTestNPub(t)
	for _, bad := range []int{0, -1, 70000} {
		if _, err := m.PreAdmitForCeremony(preAdmitReq(good, bad, time.Minute)); !errors.Is(err, ErrFIPSPreAdmissionRefused) {
			t.Fatalf("port %d was pre-admitted: %v", bad, err)
		}
	}
	if calls := helperCalls(h); len(calls) != 0 {
		t.Fatalf("the helper ran for invalid input: %v", calls)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("invalid input wrote the ACL: %v", got)
	}
	// A helper failure is REPORTED and leaves nothing admitted.
	h.failOn = good
	if _, err := m.PreAdmitForCeremony(preAdmitReq(good, 7201, time.Minute)); !errors.Is(err, ErrFIPSPreAdmissionWrite) {
		t.Fatalf("a helper failure was not reported: %v", err)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("a failed pre-admission wrote the ACL: %v", got)
	}
	if got := m.PreAdmissions(); len(got) != 0 {
		t.Fatalf("a failed pre-admission left a record: %+v", got)
	}
}

// §10.2 (7): a completed ceremony over the mesh IS the transport proof, and it
// is recorded as such — separately from anything that authorises membership.
func TestFIPSPreAdmitCeremonySuccessIsRecordedAsTheTransportProof(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _ := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)

	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	if !m.MarkCeremonySucceeded(npub, "spec hash abc, group key def") {
		t.Fatal("marking the ceremony succeeded reported no such pre-admission")
	}
	got := m.PreAdmissions()
	if len(got) != 1 || !got[0].CeremonySucceeded {
		t.Fatalf("pre-admissions = %+v, want the transport proof recorded", got)
	}
	if got[0].Promoted {
		t.Fatalf("the transport proof was mistaken for a promotion: %+v", got[0])
	}
	if m.MarkCeremonySucceeded(fipsTestNPub(t), "not pre-admitted") {
		t.Fatal("a ceremony was recorded against an npub that was never pre-admitted")
	}
}

// The promotion needs the COMMITTED INDEX to know the full port set. Without one
// it refuses by name and leaves the pre-admission in place — it never guesses.
func TestFIPSPreAdmitPromotionWithoutACommittedIndexRefuses(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true
	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 3*time.Minute)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	// A committed member with no index: the roster cannot name the full port set.
	status, err := m.Reconcile(fipsParams(ValidatorKey{Pubkey: strings.Repeat("ab", 32), Name: "joiner", Index: 0, FIPSNpub: npub}), m.nextReconcileGen())
	if err == nil {
		t.Fatalf("promotion without a committed index was reported as success: %+v", status)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("a failed promotion widened the entry: %v", ports)
	}
	if got := readACL(t, acl); len(got) != 1 {
		t.Fatalf("a failed promotion changed the ACL: %v", got)
	}
}

// ---------------------------------------------------------------------------
// §10.2 (6) — ARE THE CEREMONY ENDPOINTS IDENTITY-CHECKED?
//
// The answer is YES, and this is the evidence. `dkgServe` (dkgservice.go) wraps
// EVERY /dkg/* route in `dkgAuth`, which requires a BIP-340 signed envelope
// (`X-Arena-Envelope`) binding the route, the exact body, the session and the
// sender's own participant index, and verifies it against the declared ceremony
// roster (`verifyMeshEnvelope`, meshenvelope.go). `pairdkg.go` contains no
// `Verify(` because the check lives one layer down, in dkgservice.go.
//
// The property that matters for Option B: a host that is merely PRE-ADMITTED —
// admitted to a PORT by the firewall, with no committed identity — cannot drive
// the ceremony, because the firewall is not the authorisation.

func TestFIPSPreAdmittedPeerCannotDriveTheCeremony(t *testing.T) {
	// The refusal happens in dkgAuth, BEFORE any round runs, so this test needs
	// no signing tool: a call that fails if it is ever reached is the strongest
	// possible statement that it was not reached.
	call := func(string, any, any) error { return errors.New("the ceremony tool must not have been reached") }
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	declared := dkgTestKey(t)
	svc, err := newDKGService(spec, 1, declared, call)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	roster := Params{Validators: []ValidatorKey{
		{Pubkey: NostrPubkeyHex(declared), Name: "v1", Index: 1},
		{Pubkey: strings.Repeat("22", 32), Name: "v2", Index: 2},
	}}
	mux := http.NewServeMux()
	dkgServe(mux, svc, func() Params { return roster })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// (a) A pre-admitted HOST with no envelope at all.
	code, _, err := postRaw(srv.URL+"/dkg/round1", "{}", "")
	if err != nil {
		t.Fatal(err)
	}
	if code != 401 {
		t.Fatalf("an unsigned ceremony request must be 401, got %d", code)
	}
	// (b) A pre-admitted host that signs — under a key the ceremony does not
	//     declare. Being able to reach the port is not an identity.
	outsider := dkgTestKey(t)
	code, body := postSigned(t, srv.URL+"/dkg/round1", "/dkg/round1", outsider, 2, map[string]any{})
	if code != 401 {
		t.Fatalf("an envelope from a non-declared identity must be 401, got %d %v", code, body)
	}
	// (c) A declared member, but for the wrong route: the route is bound in.
	code, body = postSigned(t, srv.URL+"/dkg/round1/accept", "/dkg/round1", declared, 1, map[string]any{})
	if code != 401 {
		t.Fatalf("an envelope re-pointed at another route must be 401, got %d %v", code, body)
	}
	// (d) A declared member speaking honestly: it gets PAST the identity check —
	//     the round then fails because this test has no signing tool (409), and
	//     that is the proof the 401s above are the identity check and not a
	//     blanket refusal.
	code, body = postSigned(t, srv.URL+"/dkg/round1", "/dkg/round1", declared, 1, map[string]any{})
	if code == 401 {
		t.Fatalf("a declared member's own request was refused by the identity check: %d %v", code, body)
	}
	if code != 409 {
		t.Fatalf("a declared member's own request should reach the round and fail there, got %d %v", code, body)
	}
}

// postRaw posts a body with no envelope.
func postRaw(url, body, envelope string) (int, map[string]any, error) {
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if envelope != "" {
		req.Header.Set("X-Arena-Envelope", envelope)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, nil
}

func postSigned(t *testing.T, url, route string, sk *btcec.PrivateKey, participant int, body any) (int, map[string]any) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	env, err := signMeshEnvelope(sk, route, participant, "", b, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	eb, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	code, out, err := postRaw(url, string(b), string(eb))
	if err != nil {
		t.Fatal(err)
	}
	return code, out
}

// ---------------------------------------------------------------------------
// The CALLER side: the pairing CLI is what runs the ceremony, so this is where
// "a missed attempt is a RETRY, not a dead end" has to be true in practice, and
// where "an ended intent revokes" has to be true too.
//
// CHANGED BY THE OWNER'S RULING (2026-12-07). This test used to assert that a
// FAILED ceremony revokes the pre-admission immediately. That is exactly the
// anti-pattern the ruling names: the requester waited 10 minutes, the announcer
// accepted 4 minutes after the request, and the whole pairing died because the
// two windows did not overlap. A missed ATTEMPT is now a retry, and the entry
// is revoked when the INTENT ends — which is what this test asserts instead.

func TestFIPSCeremonyPreAdmissionSurvivesAFailedAttemptAndEndsWithTheIntent(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	npub := fipsTestNPub(t)
	home := t.TempDir()
	opts := pairAcceptOpts{
		Home: home, DKGAddr: "127.0.0.1:7201", DKGDeadline: time.Minute,
		// ONE attempt, so the failure is deterministic and the test is fast.
		// The unbounded "keep trying" mode is the CLI's, not this test's.
		DKGAttempts: 1,
		PreAdmit: ceremonyPreAdmitOpts{
			Enabled: true, ACL: h.acl, FIPSCtl: "fipsctl",
			AllowPeer:  "/usr/local/sbin/fips-allow-peer",
			PreFile:    filepath.Join(home, "config", "fips_preadmissions.json"),
			LocalIndex: 1,
			Run:        (&dualRunner{fips: f, helper: h}).run,
		},
	}
	req := &PendingPairRequest{
		RequestID: strings.Repeat("cd", 32), RosterPubkey: strings.Repeat("ab", 32),
		FIPSNpub: npub, ValidatorName: "joiner", DKGAddr: "127.0.0.1:7202",
		RespondsTo: strings.Repeat("ef", 32),
	}
	// The ceremony cannot complete here (no verdict key in the home), which is
	// exactly the failure path: ONE missed attempt.
	if _, _, err := pairAcceptGroupKey(opts, req, io.Discard); err == nil {
		t.Fatal("the ceremony was expected to fail in this test")
	}
	calls := helperCalls(h)
	if len(calls) != 1 {
		t.Fatalf("helper calls = %v, want ONLY the pre-admission: a missed attempt must not revoke", calls)
	}
	if calls[0][len(calls[0])-1] != "7201" {
		t.Fatalf("the pre-admission was not scoped to the ceremony port: %v", calls[0])
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 || ports[0] != 7201 {
		t.Fatalf("ports after a missed attempt = %v, want exactly [7201]: the retry needs the outbound path admitted", ports)
	}
	if got := readACL(t, h.acl); len(got) != 1 {
		t.Fatalf("a missed attempt changed the ACL: %v", got)
	}
	// THE INTENT IS WHAT KEEPS IT OPEN, and ending the intent is what closes it.
	// Nothing time-based does — that is the whole ruling.
	intentID := pairAcceptIntentID(req)
	// The store path is resolved from -home inside the command, so the test
	// reads the same default the node does.
	intentPath := pairIntentPath(home)
	if _, ok := findPairIntent(intentPath, intentID); !ok {
		t.Fatalf("the missed attempt did not persist the intent %q, so nothing can resume it", intentID)
	}
	if err := removePairIntent(intentPath, intentID); err != nil {
		t.Fatalf("end the intent: %v", err)
	}
	mesh := NewFIPSMesh(h.acl, "fipsctl")
	mesh.AllowPeer = "/usr/local/sbin/fips-allow-peer"
	mesh.PreFile = opts.PreAdmit.PreFile
	mesh.LocalIndex = 1
	mesh.IntentFile = intentPath
	mesh.Run = (&dualRunner{fips: f, helper: h}).run
	out := mesh.ReapExpiredPreAdmissions(time.Now().Add(24 * time.Hour))
	if len(out) != 1 || !out[0].Revoked {
		t.Fatalf("ending the intent did not revoke the entry: %+v", out)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("an ended intent left ports open: %v", ports)
	}
	if got := readACL(t, h.acl); len(got) != 0 {
		t.Fatalf("an ended intent left the npub admitted: %v", got)
	}
}

// ---------------------------------------------------------------------------
// THE POSITIVE, END TO END: pre-admission -> a REAL ceremony over a real
// listener -> the fact commits -> promoted to full -> joined.
//
// Skipped unless ARENA_FROST names a built arena-frost, so the default suite
// stays hermetic; run it with ARENA_FROST=... to exercise the real signing tool.

func TestFIPSPreAdmitCeremonyThenTheCommittedFactPromotes(t *testing.T) {
	if os.Getenv("ARENA_FROST") == "" {
		t.Skip("ARENA_FROST is not set, so no real FROST ceremony can run")
	}
	h := newPairHomes(t)
	f := newFakeFIPS()
	helper := newFakeAllowPeer(t)
	mesh, _ := preAdmitMesh(t, f, helper)
	aSk, aPub := newNostrKey(t)
	bSk, bPub := newNostrKey(t)
	npub := fipsTestNPub(t)
	f.probeOK[npub] = true

	la, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer la.Close()
	lb, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lb.Close()
	ceremonyPortA := la.Addr().(*net.TCPAddr).Port

	// STEP 3 OF §10.4: the accepting side admits the requester TEMPORARILY and
	// PORT-SCOPED. Its own ceremony port, and nothing else.
	if _, err := mesh.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: npub, Name: "joiner", MemberPubkey: bPub,
		Port: ceremonyPortA, Window: time.Minute, Why: "end-to-end test",
	}); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	if ports := reachablePorts(t, helper, npub); len(ports) != 1 || ports[0] != ceremonyPortA {
		t.Fatalf("ports before the ceremony = %v, want exactly [%d]", ports, ceremonyPortA)
	}

	// STEP 4: the real ceremony, over a real listener, with the real tool.
	type res struct {
		id  int
		out dkgRunResult
		err error
	}
	ch := make(chan res, 2)
	run := func(home string, id int, sk *btcec.PrivateKey, ln net.Listener, peerID int, peerNpub, peerAddr string) {
		out, err := runDKGSide(dkgRun{
			Spec: dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}, ID: id, Cohort: pairCohort,
			Home: home, Listener: ln, Deadline: 30 * time.Second,
			Peers: map[int]dkgPeer{peerID: {id: peerID, npub: peerNpub, addr: peerAddr}},
			Out:   io.Discard, VK: sk,
		})
		ch <- res{id, out, err}
	}
	go run(h.aHome, 1, aSk, la, 2, bPub, lb.Addr().String())
	go run(h.bHome, 2, bSk, lb, 1, aPub, la.Addr().String())
	var ra, rb res
	for i := 0; i < 2; i++ {
		r := <-ch
		if r.id == 1 {
			ra = r
		} else {
			rb = r
		}
	}
	if ra.err != nil || rb.err != nil {
		t.Fatalf("the ceremony failed: %v / %v", ra.err, rb.err)
	}
	if ra.out.Final.GroupKey != rb.out.Final.GroupKey {
		t.Fatalf("the two sides disagreed on the group key")
	}
	// §10.2 item 7: the ceremony's success over the transport IS the proof.
	if !mesh.MarkCeremonySucceeded(npub, "group key "+ra.out.Final.GroupKey) {
		t.Fatal("the transport proof was not recorded")
	}
	// Still NOT a member: the ports are unchanged and nothing counts as joined.
	snap := mesh.Snapshot()
	pre, _ := snap["preAdmissions"].([]FIPSPreAdmissionStatus)
	if len(pre) != 1 || !pre[0].CeremonySucceeded || pre[0].Promoted {
		t.Fatalf("pre-admissions after the ceremony = %+v", pre)
	}
	if ports := reachablePorts(t, helper, npub); len(ports) != 1 || ports[0] != ceremonyPortA {
		t.Fatalf("the ceremony alone widened the entry: %v", ports)
	}

	// STEPS 5-6: the membership fact commits (bPub, index 3, npub) and PROMOTES.
	// The promoted ports are THIS host's OWN listeners (local index 1) keyed to
	// the joiner's source address — NOT the joiner's index-3 slots. The
	// pre-existing member is a PEER too, so its index is kept off the local
	// index (a member whose index equals LocalIndex is this host and is dropped).
	member := ValidatorKey{Pubkey: aPub, Name: "v1", Index: 2, FIPSNpub: fipsTestNPub(t)}
	f.probeOK[member.FIPSNpub] = true
	joined := ValidatorKey{Pubkey: bPub, Name: "joiner", Index: 3, FIPSNpub: npub}
	status, err := mesh.Reconcile(fipsParams(member, joined), mesh.nextReconcileGen())
	if err != nil {
		t.Fatalf("reconcile after the fact: %v", err)
	}
	want, err := fullMemberPorts(1) // THIS host's index, not the member's
	if err != nil {
		t.Fatal(err)
	}
	got := reachablePorts(t, helper, npub)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("ports after the fact = %v, want THIS host's own set %v", got, want)
	}
	if peerPorts, _ := fullMemberPorts(joined.Index); fmt.Sprint(got) == fmt.Sprint(peerPorts) {
		t.Fatalf("the promoted set is the MEMBER's ports %v, not this host's %v", peerPorts, want)
	}
	isJoined := false
	for _, st := range status {
		if st.NPub == npub && st.Joined {
			isJoined = true
		}
	}
	if !isJoined {
		t.Fatalf("the promoted member is not reported joined: %+v", status)
	}
	if left := mesh.PreAdmissions(); len(left) != 0 {
		t.Fatalf("a promoted entry is still recorded as temporary: %+v", left)
	}
}

// The DURABLE half of the time box: the node reaps what another process left
// behind. A ceremony CLI that is killed after writing its record must not leave
// a port open, and this is the test that says so.
func TestFIPSPreAdmissionReaperRevokesAnotherProcessesEntry(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, acl := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)

	// The entry as the ceremony process left it: written by the helper, recorded
	// on disk, window already closed — and that process is gone.
	if _, err := h.run("fips-allow-peer", npub, "7201"); err != nil {
		t.Fatalf("seed the ACL: %v", err)
	}
	rec := preAdmissionRecord{NPub: npub, Name: "gone", Port: 7201, CreatedAt: time.Now().Add(-time.Hour).Unix(), ExpiresAt: time.Now().Add(-time.Minute).Unix(), Why: "a ceremony that never finished"}
	if err := m.writePreFile([]preAdmissionRecord{rec}); err != nil {
		t.Fatalf("seed the record: %v", err)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 1 {
		t.Fatalf("the seeded entry is not open: %v", ports)
	}
	out := m.ReapExpiredPreAdmissions(time.Now())
	if len(out) != 1 || !out[0].Revoked {
		t.Fatalf("the reaper did not revoke an expired entry from another process: %+v", out)
	}
	if got := readACL(t, acl); len(got) != 0 {
		t.Fatalf("the reaped entry is still in the ACL: %v", got)
	}
	if ports := reachablePorts(t, h, npub); len(ports) != 0 {
		t.Fatalf("the reaped entry still has open ports: %v", ports)
	}
}

// And the loop the NODE runs, so expiry does not depend on anyone calling the
// reaper by hand.
func TestFIPSPreAdmissionReaperLoopRevokesOnExpiry(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	m, _ := preAdmitMesh(t, f, h)
	npub := fipsTestNPub(t)
	if _, err := m.PreAdmitForCeremony(preAdmitReq(npub, 7201, 120*time.Millisecond)); err != nil {
		t.Fatalf("pre-admit: %v", err)
	}
	go m.StartPreAdmissionReaper(20 * time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if ports := reachablePorts(t, h, npub); len(ports) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the reaper left the entry open past its window: %v", reachablePorts(t, h, npub))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := m.PreAdmissions(); len(got) != 0 {
		t.Fatalf("an expired entry is still recorded: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// A FAILED PRE-ADMISSION IS FATAL. The ceremony dials the peer over the mesh,
// so with its ceremony port closed the attempt can only time out: a silent
// 90-minute retry loop that every status command reads as green is worse than a
// hard stop. Both call sites must return the named reason instead of printing a
// warning and running the ceremony anyway.

// The ACCEPT side: a pre-admission the helper cannot create fails the command
// with fips_preadmission_unusable, and the DKG never runs.
func TestPairAcceptFailsWhenThePreAdmissionCannotBeCreated(t *testing.T) {
	f := newFakeFIPS()
	h := newFakeAllowPeer(t)
	npub := fipsTestNPub(t)
	// The helper refuses this npub, so startCeremonyPreAdmission cannot produce
	// the entry the ceremony needs.
	h.failOn = npub
	home := t.TempDir()
	var ran bool
	opts := pairAcceptOpts{
		Home: home, DKGAddr: "127.0.0.1:7201", DKGDeadline: time.Minute, DKGAttempts: 1,
		RunDKG: func(pairDKGOpts) (dkgRunResult, error) {
			ran = true
			return dkgRunResult{}, errors.New("the ceremony must not run when the pre-admission failed")
		},
		PreAdmit: ceremonyPreAdmitOpts{
			Enabled: true, ACL: h.acl, FIPSCtl: "fipsctl",
			AllowPeer:  "/usr/local/sbin/fips-allow-peer",
			PreFile:    filepath.Join(home, "config", "fips_preadmissions.json"),
			LocalIndex: 1,
			Run:        (&dualRunner{fips: f, helper: h}).run,
		},
	}
	req := &PendingPairRequest{
		RequestID: strings.Repeat("cd", 32), RosterPubkey: strings.Repeat("ab", 32),
		FIPSNpub: npub, ValidatorName: "joiner", DKGAddr: "127.0.0.1:7202",
		RespondsTo: strings.Repeat("ef", 32),
	}
	_, _, err := pairAcceptGroupKey(opts, req, io.Discard)
	if !errors.Is(err, ErrFIPSPreAdmissionUnusable) {
		t.Fatalf("a failed pre-admission did not fail the accept with fips_preadmission_unusable: %v", err)
	}
	if !strings.Contains(err.Error(), "fips_preadmission_unusable") {
		t.Fatalf("the operator cannot see the named reason: %v", err)
	}
	if ran {
		t.Fatal("the ceremony ran even though the pre-admission failed")
	}
}

// The REQUEST side: the same rule, and the same named reason.
func TestPairRequestFailsWhenThePreAdmissionCannotBeCreated(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	// A announces with its ceremony address, so B has a peer to admit.
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
		P2PAddr: "127.0.0.2:26656", DKGAddr: "127.0.0.2:7201",
	}, io.Discard, relay.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, err := ParsePairAnnounce(&relay.snapshot()[0])
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeFIPS()
	helper := newFakeAllowPeer(t)
	// The helper refuses the announcer's npub, so no entry can be produced.
	helper.failOn = h.aNpub
	var ran bool
	fetch := func(context.Context, string) ([]PendingPair, error) {
		return PendingPairs(relay.snapshot()), nil
	}
	err = runPairRequest(pairRequestOpts{
		KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome, ValidatorName: "validator-b",
		RespondsTo: announce.ID, Relay: "ws://relay.example", NodeURL: "http://node",
		At: tNow + 1, Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 5 * time.Second,
		P2PAddr: "127.0.0.3:26666", DKGAddr: "127.0.0.3:7201",
		RunDKG: func(pairDKGOpts) (dkgRunResult, error) {
			ran = true
			return dkgRunResult{}, errors.New("the ceremony must not run when the pre-admission failed")
		},
		PreAdmit: ceremonyPreAdmitOpts{
			Enabled: true, ACL: helper.acl, FIPSCtl: "fipsctl",
			AllowPeer:  "/usr/local/sbin/fips-allow-peer",
			PreFile:    filepath.Join(h.bHome, "config", "fips_preadmissions.json"),
			LocalIndex: 2,
			Run:        (&dualRunner{fips: fake, helper: helper}).run,
		},
	}, io.Discard, relay.publish, fetch)
	if !errors.Is(err, ErrFIPSPreAdmissionUnusable) {
		t.Fatalf("a failed pre-admission did not fail the request with fips_preadmission_unusable: %v", err)
	}
	if !strings.Contains(err.Error(), "fips_preadmission_unusable") {
		t.Fatalf("the operator cannot see the named reason: %v", err)
	}
	if ran {
		t.Fatal("the ceremony ran even though the pre-admission failed")
	}
}
