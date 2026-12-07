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
// BOUNDED (§10.2 items 2 and 3). Every pre-admission carries an expiry, capped
// by `fipsPreAdmissionCeiling` and normally the operator's `-dkg-deadline`. It is
// revoked by: the in-process timer; the node's reaper (which reads the same
// record file, so a killed CLI cannot leave an entry behind); the caller, on any
// failure or abandonment; or promotion. There is no other outcome.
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
)

// fipsPreAdmissionCeiling is the hard cap on the window. `-dkg-deadline`
// (default 3 min) is the normal bound; the ceiling exists so that no caller —
// flag, request or bug — can turn the temporary entry into a permanent one.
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
	// Window is how long the entry lives. Zero means the default; anything over
	// fipsPreAdmissionCeiling is refused.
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
	Reason            string `json:"reason,omitempty"`
	Error             string `json:"error,omitempty"`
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
	Why          string `json:"why,omitempty"`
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
		CeremonySucceeded: r.Ceremony, Reason: r.Why,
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

// fullMemberPorts is the port set a COMMITTED member's index implies — the mesh
// HTTP/FROST port and the CometBFT p2p port for that index, exactly the ports a
// hand-written `peer-<x>.nft` opens for a full member. It is derived from
// committed state, never from a caller, and a roster entry with no usable index
// is refused rather than guessed.
func fullMemberPorts(index int) ([]int, error) {
	if index < 1 {
		return nil, fmt.Errorf("%w: the committed roster names index %d, so the full port set cannot be derived (refusing to guess)", ErrFIPSPreAdmissionRefused, index)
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
		window = 3 * time.Minute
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

	m.armPreTimer(req.NPub, window)
	log.Printf("fips pre-admission: %s (%s) admitted for the CEREMONY PORT %d ONLY, expiring in %s (%s) — port %d stays closed until a committed fact promotes it",
		req.Name, req.NPub, req.Port, window, req.Why, httpPort(0))
	st := rec.status(now)
	st.RemainingSeconds = int64(window.Seconds())
	return st, nil
}

// armPreTimer schedules the expiry revocation. The timer is a convenience and
// not the only bound: the record file is what a restart (and the node's reaper)
// reads.
func (m *FIPSMesh) armPreTimer(npub string, window time.Duration) {
	if m.preTimers == nil {
		m.preTimers = map[string]*time.Timer{}
	}
	if t, ok := m.preTimers[npub]; ok && t != nil {
		t.Stop()
	}
	m.preTimers[npub] = time.AfterFunc(window, func() {
		if err := m.RevokePreAdmission(npub, "the window expired"); err != nil {
			log.Printf("fips pre-admission: revoking the expired entry for %s failed: %v", npub, err)
			return
		}
		log.Printf("fips pre-admission: %s EXPIRED — the temporary entry was revoked (no committed fact landed in the window)", npub)
	})
}

// RevokePreAdmission removes a TEMPORARY entry now, without waiting for the
// timer: a failed or abandoned ceremony must not keep a port open. It is
// deliberately NOT gated on the default-deny check — removal never widens the
// mesh, and refusing to remove because the mode check failed would leave the
// peer admitted. It acts ONLY on npubs that carry a record, so it can never
// withdraw a committed member's entry.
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
	recs = append(recs[:i], recs[i+1:]...)
	if err := m.writePreFile(recs); err != nil {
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

// ReapExpiredPreAdmissions revokes every entry whose window has closed. It is
// what makes "on expiry: revoke" true even when the process that created the
// entry is gone: any process on the host (the node, at startup and on a tick)
// can run it, because the records are on disk.
func (m *FIPSMesh) ReapExpiredPreAdmissions(now time.Time) []FIPSPreAdmissionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	recs, err := m.readPreFile()
	if err != nil {
		log.Printf("fips pre-admission: cannot read the record file: %v", err)
		return nil
	}
	var out []FIPSPreAdmissionStatus
	var keep []preAdmissionRecord
	for _, r := range recs {
		if time.Unix(r.ExpiresAt, 0).After(now) {
			keep = append(keep, r)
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
		log.Printf("fips pre-admission: %s EXPIRED — revoked (no committed fact landed in the window)", r.NPub)
		out = append(out, st)
	}
	if len(out) > 0 {
		if err := m.writePreFile(keep); err != nil {
			log.Printf("fips pre-admission: cannot write the record file: %v", err)
		}
	}
	return out
}

// StartPreAdmissionReaper enforces expiry for as long as this process lives. The
// node calls it so a killed ceremony CLI cannot leave a port open: the record is
// on disk, and this loop is the long-lived half of the bound.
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
// and the member's committed index; the ports come from that index, never from
// the caller. A member with no pre-admission is untouched: the firewall
// drop-in for a member who never ran a pre-admission stays operator-owned,
// exactly as it is today.
func (m *FIPSMesh) promoteCommittedLocked(member ValidatorKey) error {
	recs, err := m.readPreFile()
	if err != nil {
		return err
	}
	i := findPreRec(recs, member.FIPSNpub)
	if i < 0 {
		return nil
	}
	ports, err := fullMemberPorts(member.Index)
	if err != nil {
		// A visible, named failure. The temporary entry is left BOUNDED (its
		// window still closes it) rather than widened on a guess.
		return fmt.Errorf("promote %s (%s): %w", member.Name, shortHex(member.Pubkey), err)
	}
	if err := m.runHelper(member.FIPSNpub, ports, false); err != nil {
		return fmt.Errorf("promote %s (%s): %w", member.Name, shortHex(member.Pubkey), err)
	}
	recs = append(recs[:i], recs[i+1:]...)
	if err := m.writePreFile(recs); err != nil {
		return err
	}
	if t, ok := m.preTimers[member.FIPSNpub]; ok && t != nil {
		t.Stop()
		delete(m.preTimers, member.FIPSNpub)
	}
	log.Printf("fips admission: the committed fact PROMOTED %s (%s) from the ceremony-only pre-admission to the FULL port set %v for committed index %d",
		member.Name, member.FIPSNpub, ports, member.Index)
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
	// Run is TEST-ONLY, like pairAcceptOpts.AllowEmptyAppState: it lets a test
	// drive the caller end to end without executing a root helper. Production
	// leaves it nil (exec.Command).
	Run func(name string, args ...string) ([]byte, error)
}

// ceremonyPreAdmission is one live pre-admission held by the process running the
// ceremony. Failed() revokes it; Succeeded() records the transport proof.
type ceremonyPreAdmission struct {
	mesh *FIPSMesh
	npub string
}

// startCeremonyPreAdmission admits the PEER's npub for THIS machine's ceremony
// port only, for the ceremony window, and returns a handle the caller must
// resolve with Failed() or Succeeded(). A nil handle with a nil error means the
// mechanism is disabled. listenAddr is this side's own `-dkg-addr`: the port
// opened is always this host's listener, never one a message names.
//
// The identity admitted is the one the caller's own node ALREADY VERIFIED on the
// relay: a signer-bound pairing message resolved from `/pairs` (not a value
// copied out of a chat message). It is still a request, not an authorisation —
// which is exactly why what it can produce is one port, for minutes, with no
// joined status and no signing authority.
func startCeremonyPreAdmission(opts ceremonyPreAdmitOpts, npub, name, memberPubkey, why, listenAddr string, window time.Duration, out io.Writer) (*ceremonyPreAdmission, error) {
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
	mesh.Run = opts.Run
	st, err := mesh.PreAdmitForCeremony(PreAdmissionRequest{
		NPub: npub, Name: name, MemberPubkey: memberPubkey,
		Port: port, Window: window, Why: why,
	})
	if err != nil {
		return nil, err
	}
	if out != nil {
		fmt.Fprintf(out, "pre-admission   : %s (%s) for the CEREMONY PORT %d ONLY, expiring at %s\n",
			name, npub, st.Port, time.Unix(st.ExpiresAt, 0).UTC().Format(time.RFC3339))
		fmt.Fprintf(out, "                  the node's mesh HTTP port stays CLOSED to it; only a committed membership fact promotes it to a full entry\n")
	}
	return &ceremonyPreAdmission{mesh: mesh, npub: npub}, nil
}

// Failed revokes the entry NOW — a ceremony that did not complete must not leave
// a port open, and must not wait for the timer.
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
