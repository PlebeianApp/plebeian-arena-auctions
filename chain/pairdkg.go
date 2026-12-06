package main

// STAGE E — the FROST ceremony, shared by `arena dkg` and the pairing flow.
//
// WHY THIS FILE EXISTS. `arena dkg` already ran a symmetric, leaderless
// two-machine ceremony: every participant states the same declaration, pushes
// its own round messages over signed envelopes, computes its OWN share, and the
// pair only succeeds if both receipts agree on one group key. That is exactly
// what a paired pair needs, so the pairing flow does not reinvent a transport:
// it calls runDKGSide, the same function cmdDKG calls.
//
// 🔐 No private key crosses the wire. Round-1 secrets and round-2 secrets stay
// inside this process (dkgParticipant); what travels is a PUBLIC package, the
// declared spec, and a signed receipt. Each side ends with its OWN share at
// cohorts/<cohort>/frost_key.json -- never the other side's.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// dkgRun is ONE participant's side of a ceremony. It is deliberately the whole
// input: spec, identity, peers, listener, deadline. Nothing here is read from a
// flag, so a caller (cmdDKG or the pairing commands) cannot disagree with the
// ceremony about what was declared.
type dkgRun struct {
	Spec     dkgSpec
	ID       int
	Cohort   string
	Home     string
	Dest     string // "" -> <home>/config/cohorts/<cohort>/frost_key.json
	VK       *btcec.PrivateKey
	Peers    map[int]dkgPeer
	Deadline time.Duration
	// ListenAddr is the host:port this participant serves on. Listener, when
	// set, overrides it (tests bind :0 and learn the address).
	ListenAddr string
	Listener   net.Listener
	ServeOnly  bool
	Out        io.Writer // nil = discard
}

// dkgRunResult is what one side keeps: its OWN final key, its signed receipt,
// the verdict over the pair, and where the share landed.
type dkgRunResult struct {
	Final     dkgFinal
	Receipt   dkgReceipt
	Verdict   dkgPairCheck
	SharePath string
	SpecHash  string
}

// runDKGSide runs one participant's side of a distributed key ceremony:
//
//	round 1  -> announce,               push to every peer
//	wait     -> every member's announcement is in
//	round 2  -> packages ADDRESSED to each peer, push
//	wait     -> every peer's package is in
//	final    -> THIS participant's key package + public package + group key
//	receipts -> fetch every peer's signed receipt, judge the pair, and wait
//	            until every declared peer fetched OURS before closing.
//
// The ceremony is symmetric by design: there is no coordinator to trust.
func runDKGSide(r dkgRun) (dkgRunResult, error) {
	if r.VK == nil {
		return dkgRunResult{}, errors.New("dkg: a signing key is required to attest the result")
	}
	if err := r.Spec.check(); err != nil {
		return dkgRunResult{}, err
	}
	if !containsID(r.Spec.Members, r.ID) {
		return dkgRunResult{}, fmt.Errorf("dkg: participant %d is not a declared member", r.ID)
	}
	if r.Cohort == "" {
		return dkgRunResult{}, errors.New("dkg: -cohort is required: it binds the receipt to the set it is for")
	}
	out := r.Out
	if out == nil {
		out = io.Discard
	}

	// The roster the envelope is verified against: every declared member,
	// keyed by the participant id its npub signs rounds under.
	params := Params{}
	params.Validators = append(params.Validators, ValidatorKey{
		Pubkey: NostrPubkeyHex(r.VK), Name: fmt.Sprintf("v%d", r.ID), Index: r.ID,
	})
	for pid, p := range r.Peers {
		params.Validators = append(params.Validators, ValidatorKey{Pubkey: p.npub, Name: fmt.Sprintf("v%d", pid), Index: pid})
	}

	svc, err := newDKGService(r.Spec, r.ID, r.VK, frostCall)
	if err != nil {
		return dkgRunResult{}, err
	}
	mux := http.NewServeMux()
	dkgServe(mux, svc, func() Params { return params })

	ln := r.Listener
	addr := r.ListenAddr
	if ln == nil {
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return dkgRunResult{}, fmt.Errorf("dkg: cannot bind %s: %v", addr, err)
		}
	}
	srv := &http.Server{Addr: ln.Addr().String(), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("dkg listener stopped: %v", err)
		}
	}()
	defer srv.Close()

	if r.ServeOnly {
		log.Printf("dkg: -serve-only: serving on %s until interrupted", ln.Addr())
		select {}
	}

	// ---- ROUND 1. Run locally, then push our announcement to every peer.
	if _, err := svc.Round1(); err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: round 1 failed: %v", err)
	}
	if err := pushAnnouncement(svc, r.VK, r.ID, r.Peers, r.Deadline); err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: pushing our announcement failed: %v", err)
	}
	if !awaitReady("round-1 announcements", r.Deadline, svc.Round1Ready) {
		return dkgRunResult{}, fmt.Errorf("dkg: timed out after %s waiting for every member's announcement", r.Deadline)
	}

	// ---- ROUND 2. Compute the packages addressed to each peer and push them.
	outs, err := svc.Round2Push()
	if err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: round 2 failed: %v", err)
	}
	if err := pushRound2(svc, r.VK, r.ID, r.Peers, outs, r.Deadline); err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: pushing round-2 packages failed: %v", err)
	}
	if !awaitReady("round-2 packages", r.Deadline, svc.InboxReady) {
		return dkgRunResult{}, fmt.Errorf("dkg: timed out after %s waiting for every peer's round-2 package", r.Deadline)
	}

	// ---- FINAL. This yields only OUR key, and a signed statement of it.
	f, receipt, err := svc.FinalFromInbox(r.Cohort)
	if err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: the final round failed: %v", err)
	}
	dest := r.Dest
	if dest == "" {
		dest = filepath.Join(r.Home, "config", "cohorts", r.Cohort, "frost_key.json")
	}
	wf := struct {
		Cohort string `json:"cohort"`
		// Participant is the FROST participant index this share belongs to. It
		// is written here so the NODE can refuse a share that was placed in the
		// wrong home (frost.go scanCohortShares checks it against the index
		// derived from the committed roster). It is a label, not the identity:
		// the roster is what chooses, and an older file that carries no label
		// (0) is still accepted.
		Participant int             `json:"participant"`
		GroupKey    string          `json:"group_key"`
		KeyPkg      json.RawMessage `json:"key_package"`
		PublicPkg   json.RawMessage `json:"public_key_package"`
	}{Cohort: r.Cohort, Participant: r.ID, GroupKey: f.GroupKey, KeyPkg: f.KeyPackage, PublicPkg: f.PublicKeyP}
	blob, err := json.Marshal(wf)
	if err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: cannot encode this participant's key record: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: cannot create %s: %v", filepath.Dir(dest), err)
	}
	if err := os.WriteFile(dest, blob, 0o600); err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: cannot write %s: %v", dest, err)
	}

	// ---- THE EXCHANGE AND THE VERDICT. Both sides compare receipts IN CODE.
	// The fetch retries, so the side that finalises first waits for the other
	// instead of deadlocking against a symmetric barrier.
	theirReceipts := make([]dkgReceipt, 0, len(r.Peers))
	for _, p := range r.Peers {
		rp, err := fetchPeerReceipt(r.VK, p, r.ID, r.Cohort, r.Deadline)
		if err != nil {
			return dkgRunResult{}, fmt.Errorf("dkg: the exchange failed, so the pair is NOT verified: %v", err)
		}
		theirReceipts = append(theirReceipts, rp)
	}
	declared := make([]int, 0, len(r.Peers))
	for pid := range r.Peers {
		declared = append(declared, pid)
	}
	sort.Ints(declared)
	if !awaitReady("every declared peer fetched our receipt", r.Deadline, func() bool { return svc.ReceiptServedBy(declared) }) {
		return dkgRunResult{}, fmt.Errorf("dkg: peer(s) %v never fetched our receipt within %s — the exchange is one-sided, so the set is NOT verified",
			svc.ReceiptUnserved(declared), r.Deadline)
	}
	verdict, err := judgePair(receipt, theirReceipts)
	if err != nil {
		return dkgRunResult{}, fmt.Errorf("dkg: THE SET DID NOT AGREE — do not use this key: %v", err)
	}
	if verdict.GroupKey != f.GroupKey {
		return dkgRunResult{}, fmt.Errorf("dkg: our key %s but the verdict says %s", f.GroupKey, verdict.GroupKey)
	}

	fmt.Fprintf(out, "dkg: participant %d of %d, cohort %q\n", r.ID, r.Spec.Max, r.Cohort)
	fmt.Fprintf(out, "dkg: spec hash   %s\n", shortHash(r.Spec.Hash()))
	fmt.Fprintf(out, "dkg: group key   %s\n", verdict.GroupKey)
	fmt.Fprintf(out, "dkg: share       %s\n", dest)
	fmt.Fprintf(out, "dkg: verdict     %d receipt(s) verified and unanimous\n", len(verdict.Receipts))

	return dkgRunResult{Final: f, Receipt: receipt, Verdict: verdict, SharePath: dest, SpecHash: r.Spec.Hash()}, nil
}

// pairDKGOpts is the pairing flow's side of the ceremony: a 2-of-2 whose ids are
// fixed by the flow itself — the announcer is participant 1, the requester is
// participant 2. Both sides derive the same declaration, so no coordinator is
// needed to agree on ids.
type pairDKGOpts struct {
	Home       string
	ID         int // 1 = announcer, 2 = requester
	PeerID     int
	PeerNpub   string
	PeerAddr   string
	ListenAddr string
	Listener   net.Listener
	Deadline   time.Duration
	Out        io.Writer
}

// runPairDKG runs this machine's side of the cooperative FROST ceremony for a
// paired pair. Each side signs its own rounds under its own verdict key and
// writes only its own share.
func runPairDKG(opts pairDKGOpts) (dkgRunResult, error) {
	if opts.Home == "" {
		return dkgRunResult{}, fmt.Errorf("%w: -home is required for the ceremony", ErrPairPayloadInvalid)
	}
	if opts.ID != 1 && opts.ID != 2 {
		return dkgRunResult{}, fmt.Errorf("%w: participant id %d is not 1 or 2", ErrPairPayloadInvalid, opts.ID)
	}
	if opts.PeerID != 3-opts.ID {
		return dkgRunResult{}, fmt.Errorf("%w: peer id %d is not the other participant", ErrPairPayloadInvalid, opts.PeerID)
	}
	if !validLowerHex(opts.PeerNpub, 32) {
		return dkgRunResult{}, fmt.Errorf("%w: peer npub %q is not 32 bytes of lowercase hex", ErrPairBadRosterKey, opts.PeerNpub)
	}
	sk, err := loadVerdictKey(filepath.Join(opts.Home, "config", "verdict_key.json"))
	if err != nil {
		return dkgRunResult{}, fmt.Errorf("%w: %v", ErrPairIdentityUnreadable, err)
	}
	return runDKGSide(dkgRun{
		Spec:       dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}},
		ID:         opts.ID,
		Cohort:     pairCohort,
		Home:       opts.Home,
		VK:         sk,
		Peers:      map[int]dkgPeer{opts.PeerID: {id: opts.PeerID, npub: opts.PeerNpub, addr: opts.PeerAddr}},
		Deadline:   opts.Deadline,
		ListenAddr: opts.ListenAddr,
		Listener:   opts.Listener,
		Out:        opts.Out,
	})
}

// dkgCohortPath is where one participant's share of a cohort lives.
func dkgCohortPath(home, cohort string) string {
	return filepath.Join(home, "config", "cohorts", cohort, "frost_key.json")
}
