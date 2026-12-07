package main

// PORT-SCOPED, TIME-BOXED PRE-ADMISSION FOR THE FROST CEREMONY
// (RULING-2026-12-06 §10.2; owner decision 2026-12-06, Option B).
//
// WHY THIS EXISTS. The membership fact carries the ceremony's output
// (`frostPublic`), so the ceremony must run BEFORE the fact commits — and the
// ceremony dials the peer over the mesh. Without something, the order is
// circular: DKG needs the mesh, the mesh needs admission, admission needs the
// committed fact, the fact needs the DKG (§9.2). §10 resolves it by admitting
// the peer for the ceremony window ONLY, because a ceremony run over the mesh is
// itself the connectivity PROOF: run it over the relay instead and the chain
// commits a cohort key for a peer that has never demonstrated it can reach the
// mesh at all (§10.1).
//
// WHY IT IS SAFE: PORT SCOPING, NOT ORDERING. The FIPS ACL grants the PEER
// (`/etc/fips/peers.allow`, one npub per line). The firewall grants PORTS
// (`/etc/fips/fips.d/peer-<x>.nft`: `ip6 saddr <derived>/128 tcp dport <p>
// accept`, default drop for everything else arriving on fips0). The two are
// separable, so this code admits the npub and opens ONLY the ceremony port
// (`-dkg-addr`, e.g. 7201). The node's mesh HTTP port (7101) stays CLOSED to
// that peer, which is what removes the unauthenticated `/state` and `/bid` read
// (including the Cashu `Proofs` those routes serve) that was the objection to
// Option B in §9.3. Note that the ceremony listener is a SEPARATE listener from
// the node's: `dkgServe` is mounted only by `runDKGSide` (pairdkg.go), so port
// 7201 serves `/dkg/*` and nothing else.
//
// THIS IS NOT ADMISSION (§10.2 item 5). A pre-admission opens one port. It does
// NOT mark the member joined (only a positive `fipsctl probe` after a COMMITTED
// fact does that — fipsadmission.go), it does NOT authorise signing, and it does
// NOT enter committed state: nothing here writes `Params`, the app hash or the
// roster. It is a second, clearly-named state that lives in the ACL and in one
// record file, and it is reported in its own `/status` section
// (`fipsAdmission.preAdmissions`), never in `members[]`.
//
// THE FACT IS THE ONLY PROMOTION PATH (§10.2 item 4). `Reconcile` — driven by
// committed `Params.Validators` — promotes a pre-admitted npub to the FULL port
// set implied by the member's committed index, and only there. No pairing
// message, no CLI flag and no request promotes anything; they can only ask for a
// temporary, port-scoped entry, and only until the window closes.
//
// BOUNDED (§10.2 items 2 and 3), AND NOW INTENT-BOUND (owner ruling,
// 2026-12-07). Every pre-admission carries an expiry, capped by
// `fipsPreAdmissionCeiling`. It is revoked by: the intent ENDING (the record
// file loses its live intent -- a completed pairing, or an explicit
// abandonment); the in-process timer and the node's reaper (which both read the
// same record file, so a killed CLI cannot leave an entry behind); or
// promotion. There is no other outcome.
//
// WHY THE WINDOW IS NO LONGER THE PAIRING'S LIFE. The ruling: "these kind of
// fragile designs - limited window scans with no retries are anti-patterns
// here ... if I start my validator today and only in 3 days does it receive a
// pairing request, that should still be a valid scenario." An entry that was
// REVOKED at expiry dropped the link mid-negotiation, and because a node's own
// ACL gates its OWN OUTBOUND connects, losing it made the peer unreachable in
// both directions -- a live FIPS link died to a timer. So the window is now a
// bound on ONE renewal cycle, not on the pairing:
//
//   - an entry with a LIVE INTENT (`Intent` names a record in the intent store)
//     is RENEWED when its window closes, for as long as the intent lives;
//   - an entry whose intent is gone, or which was never bound to one, is
//     revoked exactly as before.
//
// WHAT KEEPS RENEWAL SAFE. It is still PORT-SCOPED (the ceremony port only,
// never the node's mesh HTTP port), still TIED TO A LIVE INTENT (the store is
// read from DISK, so a bug or a stale process cannot renew anything), and still
// REVOKED WHEN THE INTENT ENDS. The intent store has no expiry field, so
// elapsed time is never a reason to give up; the only ends are a completed
// pairing and an explicit abandonment.
//
// THE PRIVILEGE (§8). The validator is not root and does not touch `fips.d/`
// itself. It invokes ONE single-purpose helper — `/usr/local/sbin/fips-allow-peer`
// — under a NOPASSWD sudo rule: `<user> ALL=(root) NOPASSWD:
// /usr/local/sbin/fips-allow-peer *`. That helper validates the npub with
// `fipsctl address` (so a bad key cannot reach either file), accepts only 1..65535
// integers as ports, passes nothing through a shell, appends to the ACL rather
// than rewriting it, and writes exactly ONE drop-in per peer. The exact command
// this code runs is `sudo -n <helper> <npub> <port>` for a pre-admission,
// `sudo -n <helper> <npub> <p1> <p2>` for a promotion, and `sudo -n <helper>
// --revoke <npub>` for a revocation — asserted in
// fipspreadmit_test.go:TestFIPSPreAdmitUsesTheNarrowPrivilege. HONEST RESIDUAL:
// a sudoers rule is command-granular, not argument-granular, so a COMPROMISED
// validator could call that one helper with a different npub or port; the
// committed-state property below is a property of the CODE PATH, not a sandbox.
// It is strictly narrower than the alternative (making `fips.d/` group-writable,
// which would let the validator write any firewall rule), and the helper still
// cannot reach `fips.yaml`/`fips.key`/`fips.nft` or the ACL MODE.
//
// DEFAULT-DENY (§10.2 item 8). Every ADD is preceded and followed by the same
// `fipsctl acl show` check `fipsadmission.go` uses, and a mesh that is not
// enforcing is refused before a byte is written. A REVOKE is deliberately NOT
// gated: removal never widens anything, and refusing to remove because the mode
// check failed would leave a peer admitted — the opposite of the requirement.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrFIPSPreAdmissionRefused: the request is not one this code will act
	// on (a malformed npub, a port outside 1..65535, a window over the ceiling,
	// no record file configured, or a promotion the committed roster cannot
	// justify). NOTHING is written.
	ErrFIPSPreAdmissionRefused = errors.New("fips_preadmission_refused")
	// ErrFIPSPreAdmissionWrite: the helper could not be run. Nothing this run
	// added is left behind.
	ErrFIPSPreAdmissionWrite = errors.New("fips_preadmission_write")
	// ErrFIPSPreAdmissionUnusable: the CALLER asked for a pre-admission and the
	// mechanism could not produce one (the helper failed, the mesh is not
	// enforcing, the record file is unusable). It is FATAL to the ceremony that
	// requested it: the ceremony dials the peer over the mesh, so with the port
	// closed the attempt can only time out. It is distinct from
	// ErrFIPSPreAdmissionRefused (the request itself was not one this code will
	// act on) and it carries the helper's own reason alongside it.
	ErrFIPSPreAdmissionUnusable = errors.New("fips_preadmission_unusable")
)

// fipsPreAdmissionCeiling is the hard cap on ONE renewal cycle. It is no
// longer a cap on the pairing: an entry bound to a live intent is RENEWED when
// this window closes, for as long as the intent lives (see the file comment).
// The ceiling still exists so that no caller -- flag, request or bug -- can
// grant a SINGLE window longer than this, and so a renewal is always a visible,
// repeated act rather than one unbounded grant.
const fipsPreAdmissionCeiling = 10 * time.Minute

// fipsAllowPeerDefault is the single-purpose root helper (see the file comment
// for the exact sudoers rule it is meant to run under).
const fipsAllowPeerDefault = "/usr/local/sbin/fips-allow-peer"

// PreAdmissionRequest is what a caller may ask for. It is deliberately not
// "authority": every field is checked, and the only thing it can produce is a
// temporary, port-scoped entry that a committed fact may later promote.
type PreAdmissionRequest struct {
	// NPub is the PEER's FIPS identity, as bech32, from the pairing message the
	// caller verified. For a mid-chain join the committed fact re-states it, and
	// the committed value is what promotion uses.
	NPub string
	// Name / MemberPubkey are attribution only: they appear in the log line and
	// in /status so an operator can tell WHICH peer this window is for.
	Name         string
	MemberPubkey string
	// Port is the LOCAL ceremony port — this side's `-dkg-addr`, never the
	// peer's. It is the only port opened.
	Port int
	// Intent names the durable pairing intent this entry belongs to (see
	// pairintent.go). It is what makes the entry RENEWABLE: while a record with
	// this id is in the intent store, the window is refreshed instead of the
	// entry being revoked. Empty means "not bound to an intent", and the entry
	// is time-boxed exactly as it was before the ruling.
	Intent string
	// Window is how long ONE renewal cycle lives. Zero means the renewal window
	// (`fipsPreAdmissionCeiling`) when Intent is set, and the historical 3
	// minutes when it is not. Anything over fipsPreAdmissionCeiling is refused.
	Window time.Duration
	// Why is the reason recorded alongside the entry, e.g. the pairing request
	// id, so the temporary entry is attributable after the fact.
	Why string
	// Now is the clock seam; nil means time.Now.
	Now time.Time
}

// FIPSPreAdmissionStatus is one pre-admission as reported to an operator. It is
// a SEPARATE type from FIPSAdmissionStatus on purpose: nothing that consumes
// member status can mistake a temporary entry for a member.
type FIPSPreAdmissionStatus struct {
	NPub              string `json:"npub"`
	Name              string `json:"name,omitempty"`
	MemberPubkey      string `json:"memberPubkey,omitempty"`
	Port              int    `json:"port"`
	CreatedAt         int64  `json:"createdAt"`
	ExpiresAt         int64  `json:"expiresAt"`
	RemainingSeconds  int64  `json:"remainingSeconds"`
	CeremonySucceeded bool   `json:"ceremonySucceeded"`
	Revoked           bool   `json:"revoked,omitempty"`
	Promoted          bool   `json:"promoted,omitempty"`
	// Intent is the pairing intent this entry is bound to, and Renewed reports
	// that a window boundary was crossed WITH a live intent, so the entry was
	// refreshed rather than revoked. A renewed entry is NOT a member, NOT
	// joined and NOT promoted: it is the same temporary, port-scoped entry with
	// a later expiry.
	Intent  string `json:"intent,omitempty"`
	Renewed bool   `json:"renewed,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Error   string `json:"error,omitempty"`
}

// preAdmissionRecord is the durable form. It is written BEFORE the ACL entry so
// that a crash between the two leaves a record to reap rather than an entry
// nobody knows about.
type preAdmissionRecord struct {
	NPub         string `json:"npub"`
	Name         string `json:"name,omitempty"`
	MemberPubkey string `json:"memberPubkey,omitempty"`
	Port         int    `json:"port"`
	CreatedAt    int64  `json:"createdAt"`
	ExpiresAt    int64  `json:"expiresAt"`
	Ceremony     bool   `json:"ceremonySucceeded,omitempty"`
	// Intent is the durable pairing intent this entry belongs to; see
	// pairintent.go. It is what the reaper consults before it revokes.
	Intent string `json:"intent,omitempty"`
	Why    string `json:"why,omitempty"`
}

type preAdmissionFile struct {
	Version int                  `json:"version"`
	Entries []preAdmissionRecord `json:"entries"`
}

func (r preAdmissionRecord) status(now time.Time) FIPSPreAdmissionStatus {
	rem := int64(time.Unix(r.ExpiresAt, 0).Sub(now).Seconds())
	if rem < 0 {
		rem = 0
	}
	return FIPSPreAdmissionStatus{
		NPub: r.NPub, Name: r.Name, MemberPubkey: r.MemberPubkey, Port: r.Port,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, RemainingSeconds: rem,
		CeremonySucceeded: r.Ceremony, Reason: r.Why, Intent: r.Intent,
	}
}

// ---------------------------------------------------------------------------
// The helper, the record file, and the clock.

// helperCommand is the exact argv this code runs. It is a function so a test can
// assert the privilege grant without executing anything.
func (m *FIPSMesh) helperCommand(npub string, ports []int, revoke bool) (string, []string) {
	helper := m.AllowPeer
	if helper == "" {
		helper = fipsAllowPeerDefault
	}
	var args []string
	if revoke {
		args = append(args, "--revoke", npub)
	} else {
		args = append(args, npub)
		for _, p := range ports {
			args = append(args, strconv.Itoa(p))
		}
	}
	name := helper
	if m.Sudo {
		name, args = "sudo", append([]string{"-n", helper}, args...)
	}
	return name, args
}

// runHelper invokes fips-allow-peer. Every value is validated before it gets
// here, nothing is passed through a shell, and the output is captured so a
// refusal names the helper's own reason.
func (m *FIPSMesh) runHelper(npub string, ports []int, revoke bool) error {
	name, args := m.helperCommand(npub, ports, revoke)
	if m.Sudo && os.Geteuid() == 0 {
		// Root does not need sudo, and a stray sudoers problem must not break a
		// node that is already privileged.
		name, args = m.AllowPeer, args[2:]
		if name == "" {
			name = fipsAllowPeerDefault
		}
	}
	out, err := m.run(name, args...)
	if err != nil {
		return fmt.Errorf("%w: %s: %v: %s", ErrFIPSPreAdmissionWrite, name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *FIPSMesh) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// readPreFile reads the record file. A missing file is an empty list, not an
// error: the common case is a host that has never pre-admitted anyone.
func (m *FIPSMesh) readPreFile() ([]preAdmissionRecord, error) {
	if m.PreFile == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(m.PreFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, m.PreFile, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}
	var f preAdmissionFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%w: %s: unparseable record file: %v", ErrFIPSPreAdmissionWrite, m.PreFile, err)
	}
	return f.Entries, nil
}

// writePreFile replaces the record file atomically (temp in the same directory,
// fsync, rename). A failure leaves the previous bytes in place.
func (m *FIPSMesh) writePreFile(recs []preAdmissionRecord) error {
	if m.PreFile == "" {
		return fmt.Errorf("%w: no record file configured (-fips-preadmissions)", ErrFIPSPreAdmissionRefused)
	}
	dir := filepath.Dir(m.PreFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, dir, err)
	}
	blob, err := json.MarshalIndent(preAdmissionFile{Version: 1, Entries: recs}, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrFIPSPreAdmissionWrite, err)
	}
	tmp, err := os.CreateTemp(dir, ".fips_preadmissions.*")
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, dir, err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(append(blob, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, name, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, name, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, name, err)
	}
	if err := os.Rename(name, m.PreFile); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrFIPSPreAdmissionWrite, m.PreFile, err)
	}
	return nil
}

func findPreRec(recs []preAdmissionRecord, npub string) int {
	for i, r := range recs {
		if r.NPub == npub {
			return i
		}
	}
	return -1
}

// fullMemberPorts is the port set a validator INDEX implies — the mesh
// HTTP/FROST port and the CometBFT p2p port that validator binds, exactly the
// ports a hand-written `peer-<x>.nft` opens for a full member. It is the SAME
// arithmetic the node binds its listeners with: httpPort(i)/p2pPort(i) over
// i = index-1 (node.go), so the derived set and the listeners can never
// diverge. At the promotion site it is called with THIS host's own index, so
// the set it returns is this host's own listeners; a value with no usable
// index is refused rather than guessed.
func fullMemberPorts(index int) ([]int, error) {
	if index < 1 {
		return nil, fmt.Errorf("%w: validator index %d names no slot, so the full port set cannot be derived (refusing to guess)", ErrFIPSPreAdmissionRefused, index)
	}
	return []int{httpPort(index - 1), p2pPort(index - 1)}, nil
}

// ceremonyPort parses the port out of this side's ceremony address
// (`-dkg-addr`, `host:port`). The port opened is always THIS host's own listener.
func ceremonyPort(addr string) (int, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0, fmt.Errorf("%w: no ceremony address given", ErrFIPSPreAdmissionRefused)
	}
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return 0, fmt.Errorf("%w: %q is not host:port", ErrFIPSPreAdmissionRefused, addr)
	}
	p, err := strconv.Atoi(addr[i+1:])
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("%w: %q names no usable port", ErrFIPSPreAdmissionRefused, addr)
	}
	return p, nil
}

// ---------------------------------------------------------------------------
// The operations.

// PreAdmitForCeremony admits ONE peer's npub and opens ONLY the ceremony port,
// for one bounded window. It is the whole of Option B's "before" state: no
// joined status, no signing authority, no committed state.
func (m *FIPSMesh) PreAdmitForCeremony(req PreAdmissionRequest) (FIPSPreAdmissionStatus, error) {
	now := req.Now
	if now.IsZero() {
		now = m.now()
	}
	window := req.Window
	if window <= 0 {
		// AN INTENT-BOUND ENTRY GETS THE RENEWAL WINDOW, not the historical 3
		// minutes: the window bounds ONE cycle, and the reaper refreshes it for
		// as long as the intent lives. An unbound entry keeps the old default.
		if req.Intent != "" {
			window = m.renewalWindow()
		} else {
			window = 3 * time.Minute
		}
	}
	if m.PreFile == "" {
		return FIPSPreAdmissionStatus{}, fmt.Errorf("%w: no record file configured (-fips-preadmissions): a pre-admission that cannot be reaped is not bounded, so it is refused", ErrFIPSPreAdmissionRefused)
	}
	if err := validateNPub(req.NPub); err != nil {
		return FIPSPreAdmissionStatus{}, fmt.Errorf("%w: %v", ErrFIPSPreAdmissionRefused, err)
	}
	if req.Port < 1 || req.Port > 65535 {
		return FIPSPreAdmissionStatus{}, fmt.Errorf("%w: port %d is outside 1..65535", ErrFIPSPreAdmissionRefused, req.Port)
	}
	if window > fipsPreAdmissionCeiling {
		return FIPSPreAdmissionStatus{}, fmt.Errorf("%w: window %s is over the %s ceiling; a temporary entry must stay temporary", ErrFIPSPreAdmissionRefused, window, fipsPreAdmissionCeiling)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// DEFAULT-DENY BEFORE ANY CHANGE. Same gate as the committed path, and the
	// same refusal — a mesh that is not enforcing is operator-broken state, not
	// something to add to.
	if err := m.requireDefaultDeny("before pre-admission"); err != nil {
		return FIPSPreAdmissionStatus{}, err
	}

	// RECORD FIRST, then the ACL. A crash between the two leaves a record the
	// reaper will revoke; the reverse would leave an open port nobody knows about.
	recs, err := m.readPreFile()
	if err != nil {
		return FIPSPreAdmissionStatus{}, err
	}
	rec := preAdmissionRecord{
		NPub: req.NPub, Name: req.Name, MemberPubkey: req.MemberPubkey, Port: req.Port,
		CreatedAt: now.Unix(), ExpiresAt: now.Add(window).Unix(), Why: req.Why,
		Intent: req.Intent,
	}
	if i := findPreRec(recs, req.NPub); i >= 0 {
		// Re-pre-admitting the same peer REFRESHES the window rather than
		// stacking entries: one peer, one entry, one port.
		rec.CreatedAt = recs[i].CreatedAt
		recs[i] = rec
	} else {
		recs = append(recs, rec)
	}
	if err := m.writePreFile(recs); err != nil {
		return FIPSPreAdmissionStatus{}, err
	}

	// THE PORT SCOPE IS THE SECURITY PROPERTY: one port, this host's ceremony
	// listener, and nothing else.
	if err := m.runHelper(req.NPub, []int{req.Port}, false); err != nil {
		// Nothing was opened; drop the record so the reaper does not have to.
		if i := findPreRec(recs, req.NPub); i >= 0 {
			recs = append(recs[:i], recs[i+1:]...)
			_ = m.writePreFile(recs)
		}
		return FIPSPreAdmissionStatus{NPub: req.NPub, Name: req.Name, Port: req.Port, Error: err.Error()}, err
	}

	// DEFAULT-DENY AFTER THE CHANGE. A widened mode is not a success, and the
	// entry this run wrote is withdrawn so the failure never leaves it open.
	if err := m.requireDefaultDeny("after pre-admission"); err != nil {
		_ = m.runHelper(req.NPub, nil, true)
		if i := findPreRec(recs, req.NPub); i >= 0 {
			recs = append(recs[:i], recs[i+1:]...)
			_ = m.writePreFile(recs)
		}
		return FIPSPreAdmissionStatus{NPub: req.NPub, Name: req.Name, Port: req.Port, Error: err.Error()}, err
	}

	m.armPreTimer(req.NPub, req.Intent, window)
	log.Printf("fips pre-admission: %s (%s) admitted for the CEREMONY PORT %d ONLY, expiring in %s (%s) — port %d stays closed until a committed fact promotes it",
		req.Name, req.NPub, req.Port, window, req.Why, httpPort(0))
	st := rec.status(now)
	st.RemainingSeconds = int64(window.Seconds())
	return st, nil
}

// armPreTimer schedules the window boundary. The timer is a convenience and
// not the only bound: the record file and the intent store are what a restart
// (and the node's reaper) read.
//
// IT RENEWS, IT DOES NOT KILL. When the window closes and the entry's intent is
// still live, the entry is REFRESHED and the timer re-armed; the old behaviour
// (revoke unconditionally) is exactly the anti-pattern the ruling names, because
// it dropped a live link to a timer.
func (m *FIPSMesh) armPreTimer(npub, intent string, window time.Duration) {
	if m.preTimers == nil {
		m.preTimers = map[string]*time.Timer{}
	}
	if t, ok := m.preTimers[npub]; ok && t != nil {
		t.Stop()
	}
	m.preTimers[npub] = time.AfterFunc(window, func() { m.onPreWindowElapsed(npub, intent) })
}

// onPreWindowElapsed is one window boundary crossing, from the in-process
// timer. It is a thin wrapper over the SAME decision the reaper makes, so the
// timer and the durable path can never disagree.
func (m *FIPSMesh) onPreWindowElapsed(npub, intent string) {
	m.mu.Lock()
	recs, err := m.readPreFile()
	if err != nil {
		m.mu.Unlock()
		log.Printf("fips pre-admission: cannot read the record file: %v", err)
		return
	}
	i := findPreRec(recs, npub)
	if i < 0 {
		m.mu.Unlock()
		return
	}
	live, err := m.intentLiveness()
	if err != nil {
		// UNREADABLE STORE: do NOT destroy the entry. A transient read failure
		// must not end a live pairing; the record stays as it is and the next
		// boundary (or the reaper) resolves it.
		m.mu.Unlock()
		log.Printf("fips pre-admission: cannot read the intent store, leaving %s as it is: %v", npub, err)
		return
	}
	if intent != "" && live[intent] {
		st, ok := m.renewLocked(recs, i, m.now())
		m.mu.Unlock()
		if ok {
			log.Printf("fips pre-admission: %s RENEWED to %s — the pairing intent %s is still live, so the ceremony port stays open",
				npub, time.Unix(st.ExpiresAt, 0).UTC().Format(time.RFC3339), intent)
			return
		}
		return
	}
	err = m.revokeLocked(recs, i, "the window expired")
	m.mu.Unlock()
	if err != nil {
		log.Printf("fips pre-admission: revoking the expired entry for %s failed: %v", npub, err)
		return
	}
	log.Printf("fips pre-admission: %s EXPIRED — the temporary entry was revoked (no live pairing intent and no committed fact)", npub)
}

// renewalWindow is the window ONE renewal grants.
func (m *FIPSMesh) renewalWindow() time.Duration {
	if m.RenewalWindow > 0 {
		return m.RenewalWindow
	}
	return fipsPreAdmissionCeiling
}

// intentLiveness reads the set of live intent ids FROM DISK. An empty
// IntentFile means "renewal is disabled", reported as an empty set (never an
// error), so every entry keeps the historical time-boxed behaviour.
func (m *FIPSMesh) intentLiveness() (map[string]bool, error) {
	if m.IntentFile == "" {
		return map[string]bool{}, nil
	}
	return readLivePairIntents(m.IntentFile)
}

// intentStorePresent reports whether the intent store file exists AT ALL. It is
// what lets the reaper tell two very different states apart:
//
//   - the file EXISTS and does not list the intent: the pairing ENDED, so the
//     entry goes now;
//   - the file does NOT exist: either nothing has ever been recorded here, or
//     this host is not looking at the file the CLI wrote. The second case is an
//     operator misconfiguration, and destroying a live pairing because of it
//     would be exactly the fragility the ruling removes, so the entry is left
//     alone and expires on its own window instead.
//
// removePairIntent always writes the (possibly empty) file, so "the pairing
// ended" is never mistaken for "the store is missing".
func (m *FIPSMesh) intentStorePresent() bool {
	if m.IntentFile == "" {
		return false
	}
	_, err := os.Stat(m.IntentFile)
	return err == nil
}

// renewLocked refreshes one entry's window and re-arms its timer. It returns
// the status the caller reports. Renewal opens nothing new and promotes
// nothing: it moves ExpiresAt forward and nothing else.
func (m *FIPSMesh) renewLocked(recs []preAdmissionRecord, i int, now time.Time) (FIPSPreAdmissionStatus, bool) {
	if i < 0 || i >= len(recs) {
		return FIPSPreAdmissionStatus{}, false
	}
	recs[i].ExpiresAt = now.Add(m.renewalWindow()).Unix()
	if err := m.writePreFile(recs); err != nil {
		log.Printf("fips pre-admission: cannot renew %s: %v", recs[i].NPub, err)
		return FIPSPreAdmissionStatus{}, false
	}
	st := recs[i].status(now)
	st.Renewed = true
	m.armPreTimer(recs[i].NPub, recs[i].Intent, m.renewalWindow())
	return st, true
}

// revokeLocked is RevokePreAdmission's body, for callers that already hold mu.
func (m *FIPSMesh) revokeLocked(recs []preAdmissionRecord, i int, why string) error {
	if i < 0 || i >= len(recs) {
		return nil
	}
	npub := recs[i].NPub
	keep := append(recs[:i:i], recs[i+1:]...)
	if err := m.writePreFile(keep); err != nil {
		return err
	}
	if t, ok := m.preTimers[npub]; ok && t != nil {
		t.Stop()
		delete(m.preTimers, npub)
	}
	if err := m.runHelper(npub, nil, true); err != nil {
		return err
	}
	if why == "" {
		why = "revoked"
	}
	log.Printf("fips pre-admission: %s revoked (%s)", npub, why)
	return nil
}

// RevokePreAdmission removes a TEMPORARY entry now, without waiting for the
// timer: an abandoned intent must not keep a port open. It is deliberately NOT
// gated on the default-deny check — removal never widens the mesh, and refusing
// to remove because the mode check failed would leave the peer admitted. It
// acts ONLY on npubs that carry a record, so it can never withdraw a committed
// member's entry.
func (m *FIPSMesh) RevokePreAdmission(npub, why string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	recs, err := m.readPreFile()
	if err != nil {
		return err
	}
	i := findPreRec(recs, npub)
	if i < 0 {
		// Not a pre-admission: nothing of ours to remove. Never touch the ACL
		// for an npub we did not put there.
		return nil
	}
	return m.revokeLocked(recs, i, why)
}

// PreAdmissionFor reports one entry, so a caller can see the intent it is bound
// to and whether it is still open.
func (m *FIPSMesh) PreAdmissionFor(npub string) (FIPSPreAdmissionStatus, bool) {
	if m == nil || m.PreFile == "" {
		return FIPSPreAdmissionStatus{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	recs, err := m.readPreFile()
	if err != nil {
		return FIPSPreAdmissionStatus{}, false
	}
	i := findPreRec(recs, npub)
	if i < 0 {
		return FIPSPreAdmissionStatus{}, false
	}
	return recs[i].status(m.now()), true
}

// ReapExpiredPreAdmissions is the window boundary for every entry, whatever
// process wrote it. It is what makes "on expiry: revoke" true even when the
// process that created the entry is gone: any process on the host (the node, at
// startup and on a tick) can run it, because the records are on disk.
//
// AND IT IS WHAT MAKES THE RULING TRUE. An entry bound to a LIVE INTENT is
// RENEWED rather than revoked — the pairing keeps trying across minutes, hours
// and days — and an entry whose intent is gone is revoked exactly as before.
// The liveness is read from DISK, so a restart, a different process and a
// different clock all reach the same decision.
func (m *FIPSMesh) ReapExpiredPreAdmissions(now time.Time) []FIPSPreAdmissionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	recs, err := m.readPreFile()
	if err != nil {
		log.Printf("fips pre-admission: cannot read the record file: %v", err)
		return nil
	}
	live, liveErr := m.intentLiveness()
	storePresent := m.intentStorePresent()
	if liveErr != nil {
		// FAIL SOFT, NOT CLOSED-ON-A-GUESS. An unreadable intent store is
		// operator-broken state, and revoking every intent-bound entry on a
		// transient read error would drop live pairings — the exact failure the
		// ruling removes. Such entries are left exactly as they are: not
		// renewed (so nothing widens) and not revoked (so nothing is destroyed
		// on a guess). Unbound entries are still reaped normally.
		log.Printf("fips pre-admission: cannot read the intent store, leaving intent-bound entries alone: %v", liveErr)
	}
	var out []FIPSPreAdmissionStatus
	var keep []preAdmissionRecord
	for _, r := range recs {
		// THE INTENT IS WHAT KEEPS THE ENTRY ALIVE, SO AN ENTRY WHOSE INTENT
		// HAS ENDED GOES NOW — it does not wait for the window. That is the
		// "revoked when the intent ends" half of the ruling, and it is what
		// stops an abandoned pairing from leaving a port open for a whole
		// renewal cycle. It is gated on the STORE EXISTING (intentStorePresent)
		// so a host pointed at the wrong file does not destroy a live pairing.
		if r.Intent != "" && liveErr == nil && storePresent && !live[r.Intent] {
			st := r.status(now)
			st.Revoked = true
			if err := m.runHelper(r.NPub, nil, true); err != nil {
				st.Error = err.Error()
				keep = append(keep, r)
				log.Printf("fips pre-admission: the intent %s for %s ended but the entry could not be revoked: %v", r.Intent, r.NPub, err)
				out = append(out, st)
				continue
			}
			if t, ok := m.preTimers[r.NPub]; ok && t != nil {
				t.Stop()
				delete(m.preTimers, r.NPub)
			}
			log.Printf("fips pre-admission: %s revoked — its pairing intent %s ended", r.NPub, r.Intent)
			out = append(out, st)
			continue
		}
		if r.Intent != "" && liveErr != nil {
			// UNREADABLE STORE: do not destroy the entry on a guess.
			keep = append(keep, r)
			continue
		}
		if time.Unix(r.ExpiresAt, 0).After(now) {
			keep = append(keep, r)
			continue
		}
		if r.Intent != "" && live[r.Intent] {
			// RENEW: the intent is live, so the window moves and the entry
			// stays. Nothing else about the entry changes.
			rec := r
			rec.ExpiresAt = now.Add(m.renewalWindow()).Unix()
			keep = append(keep, rec)
			st := rec.status(now)
			st.Renewed = true
			m.armPreTimer(rec.NPub, rec.Intent, m.renewalWindow())
			log.Printf("fips pre-admission: %s RENEWED — the pairing intent %s is still live", r.NPub, r.Intent)
			out = append(out, st)
			continue
		}
		st := r.status(now)
		st.Revoked = true
		if err := m.runHelper(r.NPub, nil, true); err != nil {
			st.Error = err.Error()
			// KEEP the record: an entry we could not revoke must not be
			// forgotten, and the next reap (or the operator) must see it.
			keep = append(keep, r)
			log.Printf("fips pre-admission: EXPIRED entry for %s could not be revoked: %v", r.NPub, err)
			out = append(out, st)
			continue
		}
		if t, ok := m.preTimers[r.NPub]; ok && t != nil {
			t.Stop()
			delete(m.preTimers, r.NPub)
		}
		log.Printf("fips pre-admission: %s EXPIRED — revoked (no live pairing intent and no committed fact)", r.NPub)
		out = append(out, st)
	}
	if len(out) > 0 {
		if err := m.writePreFile(keep); err != nil {
			log.Printf("fips pre-admission: cannot write the record file: %v", err)
		}
	}
	return out
}

// StartPreAdmissionReaper enforces expiry — and renewal — for as long as this
// process lives. The node calls it so a killed ceremony CLI cannot leave a port
// open: the record is on disk, and this loop is the long-lived half of the
// bound. It is ALSO the long-lived half of the RULING: a validator that is
// waiting for a peer to appear has its port-scoped admission renewed here,
// every tick, by a process that never ran the pairing command.
func (m *FIPSMesh) StartPreAdmissionReaper(interval time.Duration) {
	if m == nil || m.PreFile == "" {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	m.ReapExpiredPreAdmissions(m.now())
	for {
		time.Sleep(interval)
		m.ReapExpiredPreAdmissions(m.now())
	}
}

// MarkCeremonySucceeded records §10.2 item 7: a ceremony that completed over the
// mesh IS the evidence that FIPS reachability works. It is recorded NEXT TO the
// temporary entry, never in committed state, and it promotes nothing — the fact
// does that.
func (m *FIPSMesh) MarkCeremonySucceeded(npub, detail string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	recs, err := m.readPreFile()
	if err != nil {
		log.Printf("fips pre-admission: %v", err)
		return false
	}
	i := findPreRec(recs, npub)
	if i < 0 {
		return false
	}
	recs[i].Ceremony = true
	if err := m.writePreFile(recs); err != nil {
		log.Printf("fips pre-admission: %v", err)
		return false
	}
	if detail != "" {
		log.Printf("fips pre-admission: TRANSPORT PROOF — the FROST ceremony completed over the mesh with %s (%s); this is the evidence that FIPS reachability works, and it is NOT a join", npub, detail)
	} else {
		log.Printf("fips pre-admission: TRANSPORT PROOF — the FROST ceremony completed over the mesh with %s; this is the evidence that FIPS reachability works, and it is NOT a join", npub)
	}
	return true
}

// PreAdmissions is the read-only view /status serves, in its own section.
func (m *FIPSMesh) PreAdmissions() []FIPSPreAdmissionStatus {
	if m == nil || m.PreFile == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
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

// promoteCommittedLocked is §10.2 item 4 and the ONLY path from a temporary
// entry to a permanent one. It is called from Reconcile with COMMITTED Params
// and the member's committed index. A member with no pre-admission is untouched:
// the firewall drop-in for a member who never ran a pre-admission stays
// operator-owned, exactly as it is today.
//
// THE PORTS ARE THIS HOST'S OWN, NOT THE MEMBER'S. The drop-in the helper writes
// is (THIS host, PEER source)-scoped — `ip6 saddr <peer-derived>/128 tcp dport
// <port>` on this host — so its dports must be the ports THIS host listens on:
// the mesh HTTP/FROST port and the CometBFT p2p port this host binds, derived
// from THIS host's own validator index (m.LocalIndex), the same arithmetic the
// node binds with. The MEMBER's index names the PEER's slots; using it here
// opens ports this host has no listener on AND none of the ports the peer
// dials, so the mesh HTTP/FROST and CometBFT p2p traffic the promotion exists to
// carry never crosses — a SILENT block (a transport-level probe still reports
// the session up, so nothing surfaces it). member.Index is therefore only a
// VALIDITY CHECK: a member with no committed index has no committed slot, so the
// promotion is refused rather than guessed.
func (m *FIPSMesh) promoteCommittedLocked(member ValidatorKey) error {
	recs, err := m.readPreFile()
	if err != nil {
		return err
	}
	i := findPreRec(recs, member.FIPSNpub)
	if i < 0 {
		return nil
	}
	if member.Index < 1 {
		return fmt.Errorf("promote %s (%s): %w", member.Name, shortHex(member.Pubkey),
			fmt.Errorf("%w: the committed roster names index %d, so the member's committed slot cannot be confirmed (refusing to guess)", ErrFIPSPreAdmissionRefused, member.Index))
	}
	// THIS host's own index, never the member's: the ports below are this host's
	// listeners, keyed to the peer's source address. An unset local index is a
	// refusal, never a default — a wrong port set blocks the chain silently.
	ports, err := fullMemberPorts(m.LocalIndex)
	if err != nil {
		// A visible, named failure. The temporary entry is left BOUNDED (its
		// window still closes it) rather than widened on a guess.
		return fmt.Errorf("promote %s (%s): %w", member.Name, shortHex(member.Pubkey), err)
	}
	if err := m.runHelper(member.FIPSNpub, ports, false); err != nil {
		return fmt.Errorf("promote %s (%s): %w", member.Name, shortHex(member.Pubkey), err)
	}
	intentID := recs[i].Intent
	recs = append(recs[:i], recs[i+1:]...)
	if err := m.writePreFile(recs); err != nil {
		return err
	}
	if t, ok := m.preTimers[member.FIPSNpub]; ok && t != nil {
		t.Stop()
		delete(m.preTimers, member.FIPSNpub)
	}
	// THE PAIRING COMPLETED: the intent has done its work, so it ends here.
	// This — and an explicit `pair-abandon` — are the ONLY two things that end
	// an intent. Nothing time-based does, which is what makes "a request issued
	// now and answered in 3 days" a valid scenario.
	if intentID != "" && m.IntentFile != "" {
		if err := removePairIntent(m.IntentFile, intentID); err != nil {
			log.Printf("fips admission: the committed fact promoted %s but its pairing intent %s could not be cleared: %v", member.FIPSNpub, intentID, err)
		}
	}
	log.Printf("fips admission: the committed fact PROMOTED %s (%s) to the FULL port set %v — THIS host's own listeners for local index %d — for the committed member index %d",
		member.Name, member.FIPSNpub, ports, m.LocalIndex, member.Index)
	return nil
}

// ---------------------------------------------------------------------------
// The CALLER side — how `arena pair-request -wait` and `arena pair-accept` run
// the ceremony over the mesh (RULING §10.4 steps 3-4: establish the transport
// first, then run the real ceremony over it, and let success be the evidence).

// ceremonyPreAdmitOpts is the CLI's configuration. The zero value DISABLES the
// mechanism, so a library caller (and every unit test) never shells out: the
// CLI opts in explicitly.
type ceremonyPreAdmitOpts struct {
	Enabled   bool
	ACL       string
	FIPSCtl   string
	AllowPeer string
	Sudo      bool
	PreFile   string
	// LocalIndex is THIS host's own 1-based validator number (the CLI's -i).
	// It is carried onto the mesh so that a promotion deriving ports from the
	// LOCAL index (never the member's) has a real value rather than a silent
	// zero; see FIPSMesh.LocalIndex.
	LocalIndex int
	// IntentFile is the durable pairing-intent store the pre-admission's
	// RENEWAL is decided from (pairintent.go). Empty disables renewal, and the
	// entry is then one-shot exactly as it was before the ruling.
	IntentFile string
	// RenewalWindow is the window one renewal grants; zero means
	// fipsPreAdmissionCeiling.
	RenewalWindow time.Duration
	// Run is TEST-ONLY, like pairAcceptOpts.AllowEmptyAppState: it lets a test
	// drive the caller end to end without executing a root helper. Production
	// leaves it nil (exec.Command).
	Run func(name string, args ...string) ([]byte, error)
}

// ceremonyPreAdmission is one live pre-admission held by the process running the
// ceremony. Failed() revokes it; Succeeded() records the transport proof;
// Reassert() re-establishes it before a retry, so the outbound path stays
// admitted for as long as the intent lives.
type ceremonyPreAdmission struct {
	mesh   *FIPSMesh
	npub   string
	name   string
	member string
	port   int
	intent string
	window time.Duration
}

// startCeremonyPreAdmission admits the PEER's npub for THIS machine's ceremony
// port only, for the ceremony window, and returns a handle the caller must
// resolve with Failed() or Succeeded(). A nil handle with a nil error means the
// mechanism is disabled. listenAddr is this side's own `-dkg-addr`: the port
// opened is always this host's listener, never one a message names.
//
// intent is the DURABLE pairing intent this entry belongs to (pairintent.go).
// It is what makes the entry renewable: the node's reaper refreshes the window
// while the intent is live, so the admission does not expire mid-negotiation
// and the peer does not become unreachable because a timer fired.
//
// The identity admitted is the one the caller's own node ALREADY VERIFIED on the
// relay: a signer-bound pairing message resolved from `/pairs` (not a value
// copied out of a chat message). It is still a request, not an authorisation —
// which is exactly why what it can produce is one port, for minutes, with no
// joined status and no signing authority.
func startCeremonyPreAdmission(opts ceremonyPreAdmitOpts, npub, name, memberPubkey, why, intent, listenAddr string, window time.Duration, out io.Writer) (*ceremonyPreAdmission, error) {
	if !opts.Enabled {
		return nil, nil
	}
	port, err := ceremonyPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: -dkg-addr names this machine's ceremony listener, and its port is the only one opened: %v", ErrFIPSPreAdmissionRefused, err)
	}
	if opts.PreFile == "" {
		return nil, fmt.Errorf("%w: no pre-admission record file (-fips-preadmissions): an entry that nothing can reap is not bounded, so it is refused", ErrFIPSPreAdmissionRefused)
	}
	mesh := NewFIPSMesh(opts.ACL, opts.FIPSCtl)
	mesh.AllowPeer = opts.AllowPeer
	mesh.Sudo = opts.Sudo
	mesh.PreFile = opts.PreFile
	mesh.LocalIndex = opts.LocalIndex
	mesh.IntentFile = opts.IntentFile
	mesh.RenewalWindow = opts.RenewalWindow
	mesh.Run = opts.Run
	st, err := mesh.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: npub, Name: name, MemberPubkey: memberPubkey,
		Port: port, Window: window, Why: why, Intent: intent,
	})
	if err != nil {
		// The caller asked for a pre-admission and the mechanism could not
		// produce one. That is FATAL to the ceremony (see the call sites): the
		// ceremony dials the peer over the mesh, and with the port closed the
		// attempt can only time out. The sentinel names the reason; the
		// helper's own text is kept after it.
		return nil, fmt.Errorf("%w: %v", ErrFIPSPreAdmissionUnusable, err)
	}
	if out != nil {
		fmt.Fprintf(out, "pre-admission   : %s (%s) for the CEREMONY PORT %d ONLY, renewed while intent %s is live (next window ends %s)\n",
			name, npub, st.Port, intent, time.Unix(st.ExpiresAt, 0).UTC().Format(time.RFC3339))
		fmt.Fprintf(out, "                  the node's mesh HTTP port stays CLOSED to it; only a committed membership fact promotes it to a full entry\n")
	}
	return &ceremonyPreAdmission{mesh: mesh, npub: npub, name: name, member: memberPubkey, port: port, intent: intent, window: window}, nil
}

// Reassert re-establishes the entry before a RETRY. It is the retry loop's half
// of the ruling: a node's own ACL gates its own OUTBOUND connects, so a missed
// attempt must not leave the outbound path un-admitted. The call is idempotent
// — the helper adds the npub once and rewrites the one per-peer drop-in — so a
// retry never stacks entries and never widens the port set.
func (c *ceremonyPreAdmission) Reassert(out io.Writer) error {
	if c == nil || c.mesh == nil {
		return nil
	}
	_, err := c.mesh.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: c.npub, Name: c.name, MemberPubkey: c.member,
		Port: c.port, Window: c.window, Intent: c.intent,
		Why: "retry for " + c.intent,
	})
	if err != nil && out != nil {
		fmt.Fprintf(out, "pre-admission   : RE-ASSERT FAILED for %s (%v) — the retry will continue; the entry is still renewed while the intent lives\n", c.npub, err)
	}
	return err
}

// Failed revokes the entry NOW — an ABANDONED pairing must not leave a port
// open. It is NOT called when a single attempt misses: a missed attempt is a
// retry, not an abandonment (see the ruling), and the entry is renewed while the
// intent lives.
func (c *ceremonyPreAdmission) Failed(out io.Writer, why string) {
	if c == nil || c.mesh == nil {
		return
	}
	if err := c.mesh.RevokePreAdmission(c.npub, why); err != nil {
		// A revocation failure is LOUD: the entry is still bounded by its
		// window and by the node's reaper, but the operator must know.
		fmt.Fprintf(out, "pre-admission   : REVOKE FAILED for %s (%v) — it is still time-boxed; the node's reaper revokes it at expiry\n", c.npub, err)
		return
	}
	if out != nil {
		fmt.Fprintf(out, "pre-admission   : %s REVOKED (%s) — nothing was left open\n", c.npub, why)
	}
}

// Succeeded records §10.2 item 7: the ceremony completed OVER THE MESH, which is
// the evidence that FIPS reachability actually works. It promotes nothing.
func (c *ceremonyPreAdmission) Succeeded(detail string) {
	if c == nil || c.mesh == nil {
		return
	}
	c.mesh.MarkCeremonySucceeded(c.npub, detail)
}

// promotionPendingLocked reports whether any committed member carries a
// pre-admission record, so Reconcile runs the mutation path (and its
// default-deny gate) even when the ACL itself needs no change.
func (m *FIPSMesh) promotionPendingLocked(admit []ValidatorKey) bool {
	recs, err := m.readPreFile()
	if err != nil {
		return false
	}
	for _, mem := range admit {
		if findPreRec(recs, mem.FIPSNpub) >= 0 {
			return true
		}
	}
	return false
}
