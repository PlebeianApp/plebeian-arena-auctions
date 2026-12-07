package main

// VALIDATOR-DRIVEN FIPS ADMISSION (RULING-2026-12-06).
//
// THE ORDER IS THE SECURITY PROPERTY: announce -> pair request -> ACCEPTANCE
// (the committed membership fact) -> the VALIDATOR admits the member's
// COMMITTED FIPS npub -> the mesh handshake -> the member is CONFIRMED joined.
//
// WHAT AUTHORISES AN ADMISSION. Nothing in this file accepts an npub from a
// pairing message, a join request, a command line or any other caller-supplied
// value. An admission takes a ValidatorKey that was read from COMMITTED Params
// (Params.Validators, inside the app hash and inside the membership admission
// digest), and uses that member's FIPSNpub field. The pairing request is used
// ONLY to name WHICH committed member is asking; its own fips_pubkey is never
// read. That is the recurring defect class this programme has hit seven times
// ("a value the caller chooses is treated as authority"): a request may
// REQUEST, only a committed fact AUTHORISES.
//
// DEFAULT-DENY IS NEVER TOUCHED. The only file this code writes is
// peers.allow, and the only mutation it makes is adding or removing ONE
// validated npub line. allow_all, default_decision and enforcement_active live
// in fips.yaml and are OPERATOR-ONLY; this file has no code path that can
// write them, and it verifies `fipsctl acl show` says default_decision=deny +
// enforcement_active=true BEFORE every write. A mode it cannot verify is a
// refusal (ErrFIPSDefaultDenyViolated), not a warning.
//
// THE PRIVILEGE MODEL (RULING §8). The narrow form that actually works is
// STICKY-DIRECTORY + FILE OWNERSHIP, not a group-write on a root-owned file:
//
//	chmod +t /etc/fips                      # sticky: only the owner may replace
//	chown <validator>:fipsmesh /etc/fips/peers.allow
//
// WHY 0660 ALONE IS NOT ENOUGH (adversarial review, 2026-12-07). The writer
// below is atomic -- it creates its temp file in the SAME DIRECTORY and
// renames -- so it needs WRITE ON THE DIRECTORY, not write on the file. A
// group-writable 0660 file in a 0755 root:root directory fails with EACCES on
// `os.CreateTemp`, i.e. every admission dies. (On this host the file is in fact
// 0644 root:root and group `fipsmesh` does not exist, so the declared grant
// did not exist either.) The sticky bit is what makes the narrow grant
// sufficient AND bounded: rename-over-a-file-you-own is permitted under +t,
// while replacing fips.yaml / fips.key / fips.d/ is not -- those stay
// root-owned, so `allow_all` and the node identity stay out of reach.
//
// GRANTING DIRECTORY WRITE INSTEAD WOULD BE A WIDENING, NOT A CONVENIENCE:
// it would let a compromised validator replace fips.yaml (allow_all: true) and
// fips.key (impersonation -- every ACL entry written for the old npub silently
// stops matching). The sticky form is what keeps §8's "cannot flip
// allow_all/default_decision/enforcement_active, cannot write fips.yaml/
// fips.key/fips.d/, cannot control fips-firewall/nft" true. See docs/FIPS.md
// §"Validator-driven admission" for the exact commands.
//
// HONEST RESIDUAL: any ACL-write grant lets a COMPROMISED validator append a
// well-formed npub to this one file, or remove another validator's line
// (partition). The committed-state property below is a property of the CODE
// PATH (a buggy or spoofed message cannot widen the ACL), not a sandbox against
// arbitrary code execution in the validator. §8's "cannot admit an npub no
// committed fact names" holds by construction for every path through this file;
// the report states the residual plainly rather than claiming a sandbox.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrFIPSNotAccepted: the pairing request names a roster key no committed
	// fact has accepted (or a committed member with no committed FIPS
	// identity). NOTHING is written.
	ErrFIPSNotAccepted = errors.New("fips_admission_not_accepted")
	// ErrFIPSDefaultDenyViolated: `fipsctl acl show` does not say
	// default_decision=deny, allow_all=false, enforcement_active=true. The
	// admission is refused before any write.
	ErrFIPSDefaultDenyViolated = errors.New("fips_admission_default_deny_violated")
	// ErrFIPSProbeFailed: the npub was admitted but `fipsctl probe` did not
	// confirm the handshake. The member is NEVER reported joined; an entry
	// added by this run is withdrawn again (fail-safe).
	ErrFIPSProbeFailed = errors.New("fips_admission_probe_failed")
	// ErrFIPSACLWrite: peers.allow could not be read or rewritten. The
	// original file is left untouched (temp + fsync + rename).
	ErrFIPSACLWrite = errors.New("fips_admission_acl_write")
	// ErrFIPSBadIdentity: a committed FIPSNpub is not a valid npub, so it
	// cannot be admitted. The chain refuses such a fact at parse time
	// (checkMembers); this is the second check at the ACL boundary.
	ErrFIPSBadIdentity = errors.New("fips_admission_bad_identity")
	// ErrFIPSReconcileStale: this run was launched for an OLDER committed
	// roster than one that has since been launched, so it is DISCARDED before
	// it touches anything. It is not a failure -- it is the ordering guard
	// working -- and it is returned (and logged with both generations) rather
	// than swallowed, so a discarded run is visible instead of silent. See
	// FIPSMesh.gen.
	ErrFIPSReconcileStale = errors.New("fips_reconcile_stale")
)

// fipsACLState is the subset of `fipsctl acl show` this code reads. The full
// output carries more; unknown fields are ignored.
type fipsACLState struct {
	AllowAll          bool     `json:"allow_all"`
	AllowEntries      []string `json:"allow_entries"`
	AllowFile         string   `json:"allow_file"`
	AllowFileEntries  []string `json:"allow_file_entries"`
	DefaultDecision   string   `json:"default_decision"`
	EnforcementActive bool     `json:"enforcement_active"`
}

// FIPSAdmissionStatus is one member's outcome. Joined is true ONLY after a
// positive probe; Error names the failure and is never empty when Joined is
// false and admission was attempted.
type FIPSAdmissionStatus struct {
	MemberPubkey string `json:"memberPubkey"`
	Name         string `json:"name"`
	NPub         string `json:"npub,omitempty"`
	Admitted     bool   `json:"admitted"`
	Joined       bool   `json:"joined"`
	Added        bool   `json:"added"`     // this run wrote the npub
	Withdrawn    bool   `json:"withdrawn"` // this run removed the npub
	Error        string `json:"error,omitempty"`
}

// FIPSMesh owns one node's ACL. It is safe for concurrent use: the chain
// commits and the startup reconciliation may both call it.
type FIPSMesh struct {
	ACLPath string
	FIPSCtl string
	// LocalIndex is THIS host's OWN 1-based validator number — the same `-i`
	// the node binds its listeners with and the pairing CLI runs against. The
	// promotion drop-in the helper writes is (THIS host, PEER source)-scoped
	// (`ip6 saddr <peer-derived>/128 tcp dport <port>` on this host), so the
	// dports it opens MUST be the ports THIS host binds; they are derived from
	// this index, never from the promoted member's. Zero means the process
	// never learned its own number, and a promotion that needs it is REFUSED
	// rather than defaulted — a wrong port set blocks the mesh and the chain
	// SILENTLY (see promoteCommittedLocked).
	LocalIndex int
	// Run is the exec seam. Production leaves it nil (exec.Command); tests
	// inject a fake so no real fipsctl or root-owned file is touched.
	Run func(name string, args ...string) ([]byte, error)

	// AllowPeer is the single-purpose root helper (`fips-allow-peer`) that the
	// PORT-SCOPED PRE-ADMISSION and its promotion/revocation go through; Sudo
	// runs it as `sudo -n <helper> ...`. See fipspreadmit.go for the exact
	// grant and the residual.
	AllowPeer string
	Sudo      bool
	// PreFile is the durable record of TEMPORARY pre-admissions, and the file
	// the expiry reaper reads. Empty means the pre-admission mechanism is
	// unavailable, and a request for one is REFUSED rather than left unbounded.
	PreFile string
	// IntentFile is the durable record of LIVE PAIRING INTENTS (pairintent.go).
	// It is what makes an intent-bound pre-admission RENEWABLE instead of
	// one-shot: the reaper renews an entry whose intent is still in this file
	// and revokes one whose intent is gone. Empty disables renewal, and every
	// entry keeps the historical time-boxed behaviour.
	IntentFile string
	// RenewalWindow is the window one RENEWAL grants. Zero means
	// fipsPreAdmissionCeiling. It bounds a single cycle, never the pairing.
	RenewalWindow time.Duration
	// Now is the clock seam for the pre-admission window (nil = time.Now).
	Now func() time.Time

	mu        sync.Mutex
	confirmed map[string]bool // npub -> a probe has succeeded this process
	statuses  []FIPSAdmissionStatus
	last      []FIPSAdmissionStatus
	lastErr   string
	preTimers map[string]*time.Timer

	// gen is the monotonic ORDERING token for reconciliation runs (adversarial
	// review m2). Every run is launched with a token from nextReconcileGen(),
	// and Reconcile DISCARDS itself if a HIGHER token has been issued since:
	// that means a NEWER committed roster's run has been launched, and this
	// one's Params are older.
	//
	// WHY A TOKEN IS NEEDED AT ALL. mu serialises runs but does not ORDER
	// them, and a run holds mu for SECONDS while it probes a peer (the probe
	// is an exec). So the OLDER run can reach the lock LAST and, without this
	// guard, reconcile the ACL against an older Params -- re-ADDING an npub a
	// newer committed roster had just WITHDRAWN, i.e. widening the mesh beyond
	// the current roster. That is exactly the property the ruling's §3/§5
	// exist to guarantee. The requirement is that an older run never WINS, not
	// that runs are slow, so the fix is ordering, not more serialisation.
	//
	// It is an atomic and NOT guarded by mu: the token is allocated by the
	// launch site (Commit, which already holds App.mu alongside a.fipsSig, and
	// the startup pass), and mu is held for seconds by a probe -- taking it to
	// allocate a token would stall consensus on a probe. Add is a single
	// atomic, so a launch never blocks and never races.
	gen atomic.Uint64

	// beforeReconcileLock, when non-nil, runs at the TOP of Reconcile -- before
	// the generation check and before mu is taken. It is a TEST SEAM: it lets a
	// test pin the order in which two concurrent runs reach the lock, so the
	// "the OLDER run executes LAST" case can be reproduced deterministically
	// (TestFIPSStaleReconcileCannotReAddWithdrawnNPub). Production leaves it
	// nil; nothing in the package sets it outside a test.
	beforeReconcileLock func(gen uint64)
}

// NewFIPSMesh builds the node's ACL client. aclPath is peers.allow; fipsctl is
// the binary's name or absolute path.
func NewFIPSMesh(aclPath, fipsctl string) *FIPSMesh {
	if fipsctl == "" {
		fipsctl = "fipsctl"
	}
	return &FIPSMesh{ACLPath: aclPath, FIPSCtl: fipsctl, confirmed: map[string]bool{}, preTimers: map[string]*time.Timer{}}
}

func (m *FIPSMesh) run(name string, args ...string) ([]byte, error) {
	if m.Run != nil {
		return m.Run(name, args...)
	}
	return exec.Command(name, args...).CombinedOutput()
}

// Show reads the daemon's live ACL state.
func (m *FIPSMesh) Show() (fipsACLState, error) {
	out, err := m.run(m.FIPSCtl, "acl", "show")
	if err != nil {
		return fipsACLState{}, fmt.Errorf("%w: %s acl show: %v: %s", ErrFIPSACLWrite, m.FIPSCtl, err, strings.TrimSpace(string(out)))
	}
	var st fipsACLState
	if err := json.Unmarshal(out, &st); err != nil {
		return fipsACLState{}, fmt.Errorf("%w: %s acl show returned unparseable state: %v", ErrFIPSACLWrite, m.FIPSCtl, err)
	}
	return st, nil
}

// requireDefaultDeny is the gate before and after every mutation. It refuses
// unless all three operator-owned properties hold. There is deliberately no
// setter for any of them in this file.
func (m *FIPSMesh) requireDefaultDeny(stage string) error {
	st, err := m.Show()
	if err != nil {
		return err
	}
	if st.AllowAll {
		return fmt.Errorf("%w: %s: allow_all=true", ErrFIPSDefaultDenyViolated, stage)
	}
	if strings.ToLower(strings.TrimSpace(st.DefaultDecision)) != "deny" {
		return fmt.Errorf("%w: %s: default_decision=%q", ErrFIPSDefaultDenyViolated, stage, st.DefaultDecision)
	}
	if !st.EnforcementActive {
		return fmt.Errorf("%w: %s: enforcement_active=false", ErrFIPSDefaultDenyViolated, stage)
	}
	return nil
}

// probeReport is the part of `fipsctl probe --json` this file reads. The JSON
// form exits 0 for every verdict and carries the tool's own conclusion.
type probeReport struct {
	Overall string `json:"overall"`
}

// probe reports whether the peer is reachable over the mesh.
//
// WHY NOT THE EXIT CODE. `fipsctl probe` exits NON-ZERO for a genuinely
// REACHABLE peer whose round-trip measurement missed the tool's budget: the
// text says "overall partial ... The endpoint IS reachable: the session
// handshake completed end to end ... Only the round-trip measurement did not
// land inside the budget." Mapping any non-zero exit to a failure therefore
// reported a reachable joiner as NOT joined, and Reconcile then WITHDREW the
// entry it had just added -- with no retry until a restart, because the Commit
// hook is gated on a roster fingerprint. That is a false negative on the one
// path this file exists to make true, and an operator told "probe failed" is
// pushed toward the forbidden remediation (hand-editing the mesh) that §7 of
// the ruling exists to remove. So read the tool's OWN verdict.
//
// `ok` and `partial` both mean the handshake completed (they differ only in
// the RTT budget); only `failed` means the peer is not reachable.
func (m *FIPSMesh) probe(npub string) error {
	out, exitErr := m.run(m.FIPSCtl, "probe", "--json", npub)
	// Parse the body regardless of the exit code: an older or broken fipsctl
	// may not set the JSON exit status, but the verdict is still in the body.
	var rep probeReport
	if jsonErr := json.Unmarshal(bytes.TrimSpace(out), &rep); jsonErr == nil && rep.Overall != "" {
		switch strings.ToLower(strings.TrimSpace(rep.Overall)) {
		case "ok", "partial":
			return nil
		case "failed":
			return fmt.Errorf("%w: %s: probe verdict %q", ErrFIPSProbeFailed, npub, rep.Overall)
		default:
			// An unknown verdict is NOT a success: a tool that starts reporting
			// a state this code does not know must not be read as reachable.
			return fmt.Errorf("%w: %s: unrecognised probe verdict %q", ErrFIPSProbeFailed, npub, rep.Overall)
		}
	}
	if exitErr != nil {
		return fmt.Errorf("%w: %s: %v: %s", ErrFIPSProbeFailed, npub, exitErr, strings.TrimSpace(string(out)))
	}
	return nil
}

// readLines returns the ACL file's lines EXACTLY as written (comments, blanks
// and operator entries included) plus its mode. The reconciler preserves every
// line it did not put there: it mutates only exact npub matches and appends at
// the end, so a `#` comment or a hand-written entry is never dropped.
func readLines(path string) ([]string, os.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	text := string(raw)
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil, info.Mode().Perm(), nil
	}
	return strings.Split(text, "\n"), info.Mode().Perm(), nil
}

func aclEntry(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	return line
}

func containsEntry(lines []string, npub string) bool {
	for _, line := range lines {
		if aclEntry(line) == npub {
			return true
		}
	}
	return false
}

// writeEntries rewrites the file atomically: temp in the SAME directory, the
// existing mode preserved, fsync, rename, fsync the directory. A failure at any
// point leaves the original bytes in place. It writes npub lines only -- never
// a mode key, never a comment, never anything but the validated identities it
// was handed.
func writeEntries(path string, entries []string, mode os.FileMode) error {
	if mode == 0 {
		mode = 0o640
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".peers.allow.*")
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	body := ""
	if len(entries) > 0 {
		body = strings.Join(entries, "\n") + "\n"
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSACLWrite, path, err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// validateNPub checks the committed string is an npub whose payload is a real
// secp256k1 x-only point -- the same validation a join request gets, applied
// here so a malformed committed field can never reach the ACL.
func validateNPub(npub string) error {
	if _, err := decodeFIPSPubkey(npub); err != nil {
		return fmt.Errorf("%w: %q: %v", ErrFIPSBadIdentity, npub, err)
	}
	return nil
}

// rosterFIPSSignature fingerprints the committed identities, so Commit only
// touches the ACL when the committed roster actually changed. It covers the
// member order, the roster key and the FIPS npub: a re-index, a replacement or
// an identity change all produce a new signature; an unrelated block does not.
func rosterFIPSSignature(v []ValidatorKey) string {
	h := sha256.New()
	for _, m := range v {
		fmt.Fprintf(h, "%s|%s|%d|%s\n", m.Pubkey, m.Name, m.Index, m.FIPSNpub)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fipsMembership is the pure, committed-state-only input to reconciliation:
// the npubs the CURRENT roster names (admit) and the npubs only a SUPERSEDED
// cohort names (withdraw). No caller can add to either list.
type fipsMembership struct {
	admit    []ValidatorKey
	withdraw []string
	invalid  []error
}

func committedFIPSMembership(p Params) fipsMembership {
	var out fipsMembership
	current := map[string]bool{}
	for _, m := range p.Validators {
		current[m.FIPSNpub] = m.FIPSNpub != ""
	}
	seenCurrent := map[string]bool{}
	for _, m := range p.Validators {
		if m.FIPSNpub == "" {
			continue
		}
		if err := validateNPub(m.FIPSNpub); err != nil {
			out.invalid = append(out.invalid, fmt.Errorf("member %s: %w", shortHex(m.Pubkey), err))
			continue
		}
		// Dedupe: the same identity named by a re-indexed member must be
		// admitted once.
		if seenCurrent[m.FIPSNpub] {
			continue
		}
		seenCurrent[m.FIPSNpub] = true
		out.admit = append(out.admit, m)
	}
	seenWithdraw := map[string]bool{}
	for _, c := range p.Cohorts {
		for _, m := range c.Members {
			if m.FIPSNpub == "" || current[m.FIPSNpub] || seenWithdraw[m.FIPSNpub] {
				continue
			}
			if err := validateNPub(m.FIPSNpub); err != nil {
				// A historical malformed identity cannot be in the ACL
				// either; it is not a reason to refuse today's admission.
				continue
			}
			seenWithdraw[m.FIPSNpub] = true
			out.withdraw = append(out.withdraw, m.FIPSNpub)
		}
	}
	sort.Slice(out.admit, func(i, j int) bool { return out.admit[i].Index < out.admit[j].Index })
	sort.Strings(out.withdraw)
	return out
}

// nextReconcileGen allocates the ORDERING token for one reconciliation run. The
// LAUNCH SITE calls it -- synchronously, before the goroutine starts -- so the
// token records the ORDER the rosters were observed in, not the order the
// goroutines happened to reach the lock. See FIPSMesh.gen for why.
func (m *FIPSMesh) nextReconcileGen() uint64 { return m.gen.Add(1) }

// Reconcile makes this node's ACL equal to the identities the COMMITTED roster
// names. It is the ONLY admission path used by the node: called at startup and
// by Commit whenever the committed roster fingerprint changes. It is idempotent
// (an npub already present is not written again), and fail-safe (a probe failure
// on an npub this run added withdraws it and reports a named error; a refused
// default-deny check writes nothing).
//
// gen is the run's ordering token from nextReconcileGen(), allocated when the
// run was LAUNCHED. A run whose token is below the current one is DISCARDED
// before it reads or writes anything (ErrFIPSReconcileStale, naming both
// generations), because a newer roster's run has been launched and this run's
// Params are older. Without that, a probe-delayed older run can execute last
// and re-add an npub the newer committed roster withdrew.
func (m *FIPSMesh) Reconcile(p Params, gen uint64) ([]FIPSAdmissionStatus, error) {
	if m.beforeReconcileLock != nil {
		m.beforeReconcileLock(gen)
	}
	want := committedFIPSMembership(p)
	// NEVER ADMIT THIS NODE ITSELF. peers.allow is the OTHER roster members
	// (docs/FIPS.md), and a node cannot open a FIPS session to itself: its own
	// committed member must never be admitted, promoted or probed. Every
	// admitted entry carries its committed Index, and LocalIndex is THIS host's
	// own 1-based validator number, so mem.Index == m.LocalIndex identifies the
	// local member. Without this the local npub was admitted and then, because
	// its probe can only fail ("cannot probe this node"), withdrawn again on
	// EVERY reconcile -- leaving needsProbe permanently true, a false
	// "NOT joined" in the log and a joined:false row in /status. A process that
	// never learned its own number (LocalIndex == 0) must not silently drop
	// anything, so the set is left untouched in that case.
	if m.LocalIndex > 0 {
		kept := want.admit[:0]
		for _, mem := range want.admit {
			if mem.Index == m.LocalIndex {
				continue
			}
			kept = append(kept, mem)
		}
		want.admit = kept
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// THE ORDERING GUARD (adversarial review m2). A run whose token is BELOW the
	// current one was launched for an OLDER committed roster than one that has
	// since been launched, and it must not touch anything -- not the ACL, not
	// the status. Without this a probe-delayed older run can reach the lock
	// last and re-add an npub the newer committed roster withdrew, widening the
	// mesh beyond the current roster. It is DISCARDED, and the discard NAMES
	// both generations so it is visible in the log rather than silent.
	//
	// It deliberately does NOT write m.lastErr/m.statuses: the newest run owns
	// the status, and a discarded run has nothing to report about it.
	if cur := m.gen.Load(); gen < cur {
		return nil, fmt.Errorf("%w: run generation %d discarded: superseded by generation %d", ErrFIPSReconcileStale, gen, cur)
	}
	m.last = nil
	m.statuses = nil
	m.lastErr = ""

	if err := errors.Join(want.invalid...); err != nil {
		m.remember(nil, err)
		return nil, err
	}
	// LEGACY ROSTER: no committed FIPS identity anywhere. Nothing to do and,
	// deliberately, no fipsctl invocation at all -- a chain that predates the
	// field must behave exactly as it did.
	if len(want.admit) == 0 && len(want.withdraw) == 0 {
		return nil, nil
	}

	// Probe confirmation is per-process: a restarted validator re-confirms
	// once, then Commit's reconciliation is cheap. A member that has not
	// confirmed is retried on every reconciliation.
	needsProbe := false
	for _, mem := range want.admit {
		if !m.confirmed[mem.FIPSNpub] {
			needsProbe = true
			break
		}
	}
	needMutation := len(want.withdraw) > 0
	if !needMutation {
		entries, _, err := readLines(m.ACLPath)
		if err != nil {
			m.remember(nil, err)
			return nil, err
		}
		for _, mem := range want.admit {
			if !containsEntry(entries, mem.FIPSNpub) {
				needMutation = true
				break
			}
		}
	}
	// A COMMITTED member that still carries a TEMPORARY pre-admission is a
	// mutation too: the fact promotes it to the full port set (§10.2 item 4).
	// Without this the idempotent path above would skip the promotion of a peer
	// whose ACL line a pre-admission had already put there.
	if !needMutation && m.promotionPendingLocked(want.admit) {
		needMutation = true
	}
	if !needMutation && !needsProbe {
		return m.reportLocked(want)
	}

	// DEFAULT-DENY BEFORE ANY CHANGE. A mesh that is not enforcing is
	// operator-owned broken state; we do not add to it, and we do not "fix" it.
	if err := m.requireDefaultDeny("before change"); err != nil {
		m.remember(nil, err)
		return nil, err
	}

	entries, mode, err := readLines(m.ACLPath)
	if err != nil {
		m.remember(nil, err)
		return nil, err
	}
	added := map[string]bool{}
	withdrawn := map[string]bool{}
	changed := false
	for _, npub := range want.withdraw {
		if !containsEntry(entries, npub) {
			continue
		}
		next := entries[:0]
		for _, e := range entries {
			if aclEntry(e) != npub {
				next = append(next, e)
			}
		}
		entries = append([]string(nil), next...)
		withdrawn[npub] = true
		changed = true
	}
	for _, mem := range want.admit {
		if containsEntry(entries, mem.FIPSNpub) {
			continue
		}
		entries = append(entries, mem.FIPSNpub)
		added[mem.FIPSNpub] = true
		changed = true
	}
	if changed {
		if err := writeEntries(m.ACLPath, entries, mode); err != nil {
			m.remember(nil, err)
			return nil, err
		}
		// DEFAULT-DENY AFTER THE CHANGE. If the daemon now reports a widened
		// mode, the admission is not reported as a success, and any entry this
		// run added is withdrawn so the failure never leaves a wider ACL.
		if err := m.requireDefaultDeny("after change"); err != nil {
			if len(added) > 0 {
				cur, curMode, rerr := readLines(m.ACLPath)
				if rerr == nil {
					var keep []string
					for _, e := range cur {
						if !added[aclEntry(e)] {
							keep = append(keep, e)
						}
					}
					_ = writeEntries(m.ACLPath, keep, curMode)
				}
			}
			m.remember(nil, err)
			return nil, err
		}
	}

	// THE FACT PROMOTES (§10.2 item 4) — AND NOTHING ELSE DOES. This is the only
	// call site, it is reached only with COMMITTED Params, and the ports are
	// derived from the member's committed index. A member that never had a
	// pre-admission is untouched: its firewall drop-in stays operator-owned, as
	// it is today. A promotion that cannot be justified is a NAMED failure that
	// leaves the temporary entry bounded rather than a wider one.
	var promoteErr error
	for _, mem := range want.admit {
		if err := m.promoteCommittedLocked(mem); err != nil {
			promoteErr = errors.Join(promoteErr, err)
		}
	}
	if promoteErr != nil {
		m.remember(nil, promoteErr)
		return nil, promoteErr
	}

	statuses := map[string]*FIPSAdmissionStatus{}
	for _, mem := range want.admit {
		statuses[mem.FIPSNpub] = &FIPSAdmissionStatus{
			MemberPubkey: mem.Pubkey, Name: mem.Name, NPub: mem.FIPSNpub,
			Admitted: containsEntry(entries, mem.FIPSNpub), Added: added[mem.FIPSNpub],
		}
	}
	for _, npub := range want.withdraw {
		if withdrawn[npub] {
			statuses[npub] = &FIPSAdmissionStatus{NPub: npub, Withdrawn: true}
		}
	}

	var firstErr error
	// HANDSHAKE THEN CONFIRMATION. A positive probe is the ONLY thing that
	// sets Joined. A failure is named on the member and, if this run added the
	// entry, the entry is withdrawn again so a failed handshake never leaves a
	// newly-widened ACL behind.
	for _, mem := range want.admit {
		st := statuses[mem.FIPSNpub]
		if m.confirmed[mem.FIPSNpub] {
			st.Joined = true
			continue
		}
		if err := m.probe(mem.FIPSNpub); err != nil {
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			if added[mem.FIPSNpub] {
				cur, curMode, rerr := readLines(m.ACLPath)
				if rerr == nil && containsEntry(cur, mem.FIPSNpub) {
					var keep []string
					for _, e := range cur {
						if aclEntry(e) != mem.FIPSNpub {
							keep = append(keep, e)
						}
					}
					if werr := writeEntries(m.ACLPath, keep, curMode); werr == nil {
						st.Admitted = false
					}
				}
			}
			continue
		}
		m.confirmed[mem.FIPSNpub] = true
		st.Joined = true
	}
	m.statuses = make([]FIPSAdmissionStatus, 0, len(statuses))
	for _, st := range statuses {
		m.statuses = append(m.statuses, *st)
	}
	sort.Slice(m.statuses, func(i, j int) bool {
		if m.statuses[i].Name != m.statuses[j].Name {
			return m.statuses[i].Name < m.statuses[j].Name
		}
		return m.statuses[i].NPub < m.statuses[j].NPub
	})
	m.remember(m.statuses, firstErr)
	return m.statuses, firstErr
}

// confirmedLocked is a tiny adapter so the probe cache lives in one place.
func (m *FIPSMesh) confirmedLocked() bool { return false }

// AdmitPairRequest is the pairing path: a kind-1458 request may ASK, but only
// the committed member it names AUTHORISES. req.FIPSPubkey is deliberately
// never read -- not for validation, not for a fallback. The npub admitted is
// the one in the committed roster, so a request naming an npub no committed
// fact names (or naming a different npub for an accepted member) changes
// nothing.
func (m *FIPSMesh) AdmitPairRequest(req PairRequest, p Params) (FIPSAdmissionStatus, error) {
	member, ok := p.Roster()[req.RosterPubkey]
	if !ok {
		err := fmt.Errorf("%w: pairing request from %s names no current roster member; its fips_pubkey is not authority", ErrFIPSNotAccepted, req.RosterPubkey)
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return FIPSAdmissionStatus{MemberPubkey: req.RosterPubkey, Error: err.Error()}, err
	}
	if member.FIPSNpub == "" {
		err := fmt.Errorf("%w: committed member %s (%s) names no committed FIPS identity", ErrFIPSNotAccepted, member.Name, shortHex(member.Pubkey))
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, Error: err.Error()}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateNPub(member.FIPSNpub); err != nil {
		m.lastErr = err.Error()
		return FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, Error: err.Error()}, err
	}
	if err := m.requireDefaultDeny("pairing admission"); err != nil {
		m.lastErr = err.Error()
		return FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, NPub: member.FIPSNpub, Error: err.Error()}, err
	}
	entries, mode, err := readLines(m.ACLPath)
	if err != nil {
		m.lastErr = err.Error()
		return FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, NPub: member.FIPSNpub, Error: err.Error()}, err
	}
	st := FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, NPub: member.FIPSNpub, Admitted: true}
	if !containsEntry(entries, member.FIPSNpub) {
		entries = append(entries, member.FIPSNpub)
		if err := writeEntries(m.ACLPath, entries, mode); err != nil {
			m.lastErr = err.Error()
			return FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, NPub: member.FIPSNpub, Error: err.Error()}, err
		}
		st.Added = true
		if err := m.requireDefaultDeny("after pairing admission"); err != nil {
			cur, curMode, rerr := readLines(m.ACLPath)
			if rerr == nil && containsEntry(cur, member.FIPSNpub) {
				var keep []string
				for _, e := range cur {
					if aclEntry(e) != member.FIPSNpub {
						keep = append(keep, e)
					}
				}
				_ = writeEntries(m.ACLPath, keep, curMode)
				st.Added, st.Admitted = false, false
			}
			m.lastErr = err.Error()
			return FIPSAdmissionStatus{MemberPubkey: member.Pubkey, Name: member.Name, NPub: member.FIPSNpub, Error: err.Error()}, err
		}
	}
	if err := m.probe(member.FIPSNpub); err != nil {
		st.Error = err.Error()
		if st.Added {
			cur, curMode, rerr := readLines(m.ACLPath)
			if rerr == nil && containsEntry(cur, member.FIPSNpub) {
				var keep []string
				for _, e := range cur {
					if aclEntry(e) != member.FIPSNpub {
						keep = append(keep, e)
					}
				}
				if werr := writeEntries(m.ACLPath, keep, curMode); werr == nil {
					st.Admitted = false
				}
			}
		}
		m.lastErr = err.Error()
		return st, err
	}
	m.confirmed[member.FIPSNpub] = true
	st.Joined = true
	return st, nil
}

// remember records the last run for /status and the operator log. It is called
// with the lock held.
func (m *FIPSMesh) remember(statuses []FIPSAdmissionStatus, err error) {
	m.statuses = append([]FIPSAdmissionStatus(nil), statuses...)
	m.last = append([]FIPSAdmissionStatus(nil), m.statuses...)
	if err != nil {
		m.lastErr = err.Error()
	} else {
		m.lastErr = ""
	}
}

// reportLocked builds the idempotent no-op report: every admitted member is
// already in the ACL, and the probe cache says which ones have completed the
// handshake.
func (m *FIPSMesh) reportLocked(want fipsMembership) ([]FIPSAdmissionStatus, error) {
	out := make([]FIPSAdmissionStatus, 0, len(want.admit)+len(want.withdraw))
	for _, mem := range want.admit {
		out = append(out, FIPSAdmissionStatus{
			MemberPubkey: mem.Pubkey, Name: mem.Name, NPub: mem.FIPSNpub,
			Admitted: true, Joined: m.confirmed[mem.FIPSNpub],
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	m.statuses = out
	m.last = append([]FIPSAdmissionStatus(nil), out...)
	m.lastErr = ""
	return out, nil
}

// reconcileFIPS runs one reconciliation and makes every outcome VISIBLE in the
// node log. A member is only ever reported as joined after a positive probe;
// a non-joined member is named with the reason. The error is also logged so a
// default-deny refusal or a write failure is never a silent success.
func reconcileFIPS(m *FIPSMesh, p Params, why string, gen uint64) {
	statuses, err := m.Reconcile(p, gen)
	for _, st := range statuses {
		switch {
		case st.Joined:
			log.Printf("fips admission (%s): %s (%s) JOINED on %s", why, st.Name, shortHex(st.MemberPubkey), st.NPub)
		case st.Error != "":
			log.Printf("fips admission (%s): %s (%s) NOT joined: %s", why, st.Name, shortHex(st.MemberPubkey), st.Error)
		case st.Withdrawn:
			log.Printf("fips admission (%s): withdrew %s (no longer committed)", why, st.NPub)
		}
	}
	if err != nil {
		log.Printf("fips admission (%s): %v", why, err)
	}
}

// Snapshot is the read-only view /status serves. Never nil-unsafe: a node with
// no FIPS mesh returns nil.
func (m *FIPSMesh) Snapshot() map[string]any {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]any{"acl": m.ACLPath, "members": append([]FIPSAdmissionStatus(nil), m.last...)}
	// TEMPORARY pre-admissions are reported in their OWN section, never in
	// members[]: nothing that reads "members" can mistake a window for a join.
	if pre := m.preAdmissionsLocked(); len(pre) > 0 {
		out["preAdmissions"] = pre
	}
	if m.lastErr != "" {
		out["error"] = m.lastErr
	}
	return out
}

// preAdmissionsLocked is PreAdmissions with the lock already held.
func (m *FIPSMesh) preAdmissionsLocked() []FIPSPreAdmissionStatus {
	recs, err := m.readPreFile()
	if err != nil {
		return []FIPSPreAdmissionStatus{{Error: err.Error()}}
	}
	now := m.now()
	out := make([]FIPSPreAdmissionStatus, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.status(now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExpiresAt < out[j].ExpiresAt })
	return out
}
