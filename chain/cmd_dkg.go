package main

// `arena dkg` — run ONE participant's side of a distributed key ceremony.
//
// SYMMETRIC BY DESIGN. There is no coordinator role: every node runs this same
// command, pushes its own announcement, polls until it has everyone's, pushes
// its round-2 packages, polls again, and then computes its own final key and
// prints a signed receipt. Nothing decides the outcome except the receipts,
// which is the whole point — a coordinator would be one more party to trust.
//
// HOW TO USE IT (one command per machine, identical except -id and -peers):
//
//	arena dkg -root <dir> -id 1 -cohort pair-1 -max 2 -min 2 \
//	  -peer 2:<npub>:<host:port> -peer 1:<npub>:<host:port> \
//	  -port 7201
//
// `-peer` carries three things in one flag — the participant id, its roster
// npub (which the envelope is verified against), and where to reach it — because
// a ceremony missing any one of them cannot admit the peer anyway.
//
// WHAT IT WRITES. Only this participant's own key package, to `-out` (default
// `config/cohorts/<cohort>/frost_key.json` under -root's v<id>). It never writes
// another participant's material, and nothing it prints contains a secret.
//
// WHAT IT PRINTS. A one-line receipt summary and the receipt JSON, so an
// operator can compare the two machines by eye: the GROUP KEY and SPEC HASH must
// be identical on both, and a mismatch means the ceremony did not complete.

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// dkgPeer is one declared peer: who it is, and where it is.
type dkgPeer struct {
	id   int
	npub string
	addr string // host:port of its dkg listener
}

// parsePeerFlag reads "id:npub:host:port". The npub contains no colon, and the
// address holds exactly one, so the split is unambiguous.
func parsePeerFlag(s string) (dkgPeer, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 {
		return dkgPeer{}, fmt.Errorf("-peer must be id:npub:host:port, got %q", s)
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil || id < 1 {
		return dkgPeer{}, fmt.Errorf("-peer id %q is not a positive integer", parts[0])
	}
	npub := strings.ToLower(parts[1])
	if !validLowerHex(npub, 32) {
		return dkgPeer{}, fmt.Errorf("-peer npub for id %d must be 32 bytes of lowercase hex, got %q", id, parts[1])
	}
	addr := parts[2]
	if _, _, err := net.SplitHostPort(addr); err != nil {
		// An UNBRACKETED IPv6 address — the FIPS form the operator actually has,
		// e.g. fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb:7201 — is refused by
		// SplitHostPort, which cannot tell the port from the address. The FIPS
		// transport IS IPv6, so requiring brackets would put the trap on the most
		// common form: the operator copies the address fipsctl printed, it fails,
		// and the message does not say why.
		//
		// The port is unambiguously the LAST field, because neither the id nor the
		// npub contains a colon and the address is everything between them. Rebuild
		// in canonical bracketed form, which also makes the push URL legal (an
		// unbracketed IPv6 host in a URL is not a valid URL).
		if i := strings.LastIndex(addr, ":"); i > 0 {
			host, port := addr[:i], addr[i+1:]
			if allDigits(port) {
				addr = net.JoinHostPort(host, port)
			}
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return dkgPeer{}, fmt.Errorf("-peer address for id %d is not host:port: %q", id, parts[2])
	}
	// THE SPLIT ABOVE IS A HEURISTIC, so its RESULT must be checked. Taking the last
	// colon-field as the port is right for the intended form
	// (fd85:4474:…:94fb:7201) and wrong when the port is absent or there is an
	// extra field: "2001:db8::1234" splits to host "2001:db8:" and "fd85::1" to
	// "fd85:", and "127.0.0.1:80:8080" to "127.0.0.1:80". None of those is a host,
	// but every one of them used to be ACCEPTED, and then failed inside the push
	// URL where the retry loop treats a parse error as transient — so the operator
	// got a three-minute wait and a message about the network instead of about
	// their typo. Refusing an impossible host here keeps the complaint attached to
	// the argument.
	if !validHost(host) {
		return dkgPeer{}, fmt.Errorf("-peer host for id %d is not a host — if it is an IPv6 address, bracket it ([fd85::1]:7201) so the port is unambiguous: %q", id, parts[2])
	}
	// SplitHostPort TOLERATES an empty port ("host:") and an empty host (":7201"),
	// so without this check they parse cleanly and then fail at dial time with a
	// message about the NETWORK rather than about the argument. Refusing them here
	// keeps the complaint attached to the thing the operator can fix.
	if host == "" {
		return dkgPeer{}, fmt.Errorf("-peer address for id %d has no host: %q", id, parts[2])
	}
	// The port must be ALL DIGITS, and that is stricter than Atoi on purpose:
	// Atoi accepts a sign, so "+7201" became 7201 and passed a numeric range
	// check — then the push URL failed to parse and pushUntilAccepted retried the
	// unparseable address for the WHOLE deadline. An operator's stray "+" cost
	// three minutes and then reported a parse error, which reads like a network
	// fault. Rejecting the character, not just the value, is the difference
	// between a typo that fails instantly and one that fails slowly and obscurely.
	if !allDigits(port) {
		return dkgPeer{}, fmt.Errorf("-peer port for id %d must be digits only: %q", id, port)
	}
	portNum, perr := strconv.Atoi(port)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return dkgPeer{}, fmt.Errorf("-peer port for id %d is not a port number (1-65535): %q", id, port)
	}
	return dkgPeer{id: id, npub: npub, addr: addr}, nil
}

// allDigits reports whether s is a non-empty run of ASCII digits.
func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// validHost reports whether h can be a host at all: a literal IP (v4 or v6) or a
// DNS name. It exists because the bare-IPv6 split above is a GUESS — a leftover
// colon in the "host" means the guess took the wrong field, and a DNS name cannot
// contain one.
func validHost(h string) bool {
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil {
		return true // covers both IPv4 and IPv6 literals
	}
	if strings.ContainsAny(h, ":[]/ 	") {
		return false
	}
	for _, r := range h {
		alnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !alnum && r != '.' && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func cmdDKG(args []string) {
	fs := flag.NewFlagSet("dkg", flag.ExitOnError)
	root := fs.String("root", "run/chain", "chain root dir (holds v<id>/config/verdict_key.json)")
	id := fs.Int("id", 1, "this participant's id in the ceremony (1-based, dense)")
	cohort := fs.String("cohort", "", "cohort id this ceremony produces a key for (required)")
	max := fs.Int("max", 2, "declared set size")
	min := fs.Int("min", 2, "declared threshold")
	port := fs.Int("port", 7201, "port this node's dkg listener binds")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the listener binds (the FIPS address on a deployed node)")
	out := fs.String("out", "", "where to write this participant's key package")
	deadline := fs.Duration("deadline", 3*time.Minute, "how long to wait for peers before giving up")
	wait := fs.Bool("serve-only", false, "serve the endpoint and wait; do not run the ceremony (for a manual drive)")
	var peers multiFlag
	fs.Var(&peers, "peer", "a declared peer as id:npub:host:port (repeatable; include yourself for the roster)")
	fs.Parse(args)

	if *cohort == "" {
		log.Fatal("dkg: -cohort is required: it binds the receipt to the set it is for")
	}

	// ---- the declaration. Every participant states it INDEPENDENTLY, from its
	// own configuration. This is the value the whole ceremony is bound to, so it
	// is built here and never taken from a peer's message.
	spec := dkgSpec{Max: *max, Min: *min, Members: denseIDs(*max)}
	if err := spec.check(); err != nil {
		log.Fatalf("dkg: %v", err)
	}

	// ---- who we are: the roster npub is this node's verdict key, which is also
	// what signs the envelope and the receipt.
	home := homeOf(*root, *id-1)
	vk, err := loadVerdictKey(filepath.Join(home, "config", "verdict_key.json"))
	if err != nil {
		log.Fatalf("dkg: this node has no verdict key at %s: %v", filepath.Join(home, "config"), err)
	}
	me := NostrPubkeyHex(vk)

	// ---- the roster: every declared peer plus ourselves, so the envelope check
	// can resolve each caller's participant index.
	params := Params{}
	peersByID := map[int]dkgPeer{}
	for _, raw := range peers {
		p, err := parsePeerFlag(raw)
		if err != nil {
			log.Fatalf("dkg: %v", err)
		}
		if p.id == *id {
			continue // ourselves
		}
		if !containsID(spec.Members, p.id) {
			log.Fatalf("dkg: -peer %d is not a declared member of a %d-member set", p.id, spec.Max)
		}
		if _, dup := peersByID[p.id]; dup {
			log.Fatalf("dkg: -peer %d given twice", p.id)
		}
		peersByID[p.id] = p
	}
	if len(peersByID) != spec.Max-1 {
		log.Fatalf("dkg: a %d-member set needs %d peers, got %d", spec.Max, spec.Max-1, len(peersByID))
	}
	params.Validators = append(params.Validators,
		ValidatorKey{Pubkey: me, Name: fmt.Sprintf("v%d", *id), Index: *id})
	for pid, p := range peersByID {
		params.Validators = append(params.Validators,
			ValidatorKey{Pubkey: p.npub, Name: fmt.Sprintf("v%d", pid), Index: pid})
	}

	svc, err := newDKGService(spec, *id, vk, frostCall)
	if err != nil {
		log.Fatalf("dkg: %v", err)
	}

	mux := http.NewServeMux()
	dkgServe(mux, svc, func() Params { return params })
	addr := net.JoinHostPort(*meshHost, strconv.Itoa(*port))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("dkg: cannot bind %s: %v", addr, err)
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("dkg listener stopped: %v", err)
		}
	}()
	log.Printf("dkg: participant %d of %d (threshold %d), cohort %q", *id, spec.Max, spec.Min, *cohort)
	log.Printf("dkg: listener on %s; spec hash %s", addr, shortHash(spec.Hash()))
	log.Printf("dkg: roster: %s", rosterLine(me, peersByID))

	if *wait {
		log.Printf("dkg: -serve-only: serving until interrupted")
		select {} // wait for a signal; the driver is external
	}

	// ---- ROUND 1. Run locally, then push our announcement to every peer.
	if _, err := svc.Round1(); err != nil {
		log.Fatalf("dkg: round 1 failed: %v", err)
	}
	if err := pushAnnouncement(svc, vk, *id, peersByID, *deadline); err != nil {
		log.Fatalf("dkg: pushing our announcement failed: %v", err)
	}

	// ---- wait for the full set, rather than sleeping and hoping.
	if !awaitReady("round-1 announcements", *deadline, svc.Round1Ready) {
		log.Fatalf("dkg: timed out after %s waiting for every member's announcement — another node is not running, or the mesh is not admitting it", *deadline)
	}

	// ---- ROUND 2. Compute the packages addressed to each peer and push them.
	outs, err := svc.Round2Push()
	if err != nil {
		log.Fatalf("dkg: round 2 failed: %v", err)
	}
	if err := pushRound2(svc, vk, *id, peersByID, outs, *deadline); err != nil {
		log.Fatalf("dkg: pushing round-2 packages failed: %v", err)
	}

	if !awaitReady("round-2 packages", *deadline, svc.InboxReady) {
		log.Fatalf("dkg: timed out after %s waiting for every peer's round-2 package", *deadline)
	}

	// ---- FINAL. This yields only OUR key, and a signed statement of it.
	f, receipt, err := svc.FinalFromInbox(*cohort)
	if err != nil {
		log.Fatalf("dkg: the final round failed: %v", err)
	}

	// ---- persist, for us only. The WHOLE final record is written, not just the
	// key package: a signing round needs the public key package to aggregate, so
	// a file holding only key_package would be unusable the moment it is needed.
	wf := struct {
		Cohort    string          `json:"cohort"`
		GroupKey  string          `json:"group_key"`
		KeyPkg    json.RawMessage `json:"key_package"`
		PublicPkg json.RawMessage `json:"public_key_package"`
	}{Cohort: *cohort, GroupKey: f.GroupKey, KeyPkg: f.KeyPackage, PublicPkg: f.PublicKeyP}
	blob, err := json.Marshal(wf)
	if err != nil {
		log.Fatalf("dkg: cannot encode this participant's key record: %v", err)
	}

	dest := *out
	if dest == "" {
		dest = filepath.Join(home, "config", "cohorts", *cohort, "frost_key.json")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		log.Fatalf("dkg: cannot create %s: %v", filepath.Dir(dest), err)
	}
	if err := os.WriteFile(dest, blob, 0o600); err != nil {
		log.Fatalf("dkg: cannot write %s: %v", dest, err)
	}

	// ---- THE EXCHANGE AND THE VERDICT. Until this existed, the two sides never
	// compared anything and a split pair exited 0 — the operator compared printed
	// receipts by eye. Now each side fetches the peer's signed receipt, the pair is
	// judged on the receipts alone, and a disagreement is a FAILURE, not a note.
	// The fetch RETRIES, so the side that finalises first waits for the other
	// instead of deadlocking against a symmetric barrier.
	theirReceipts := make([]dkgReceipt, 0, len(peersByID))
	for pid, p := range peersByID {
		if pid == *id {
			continue
		}
		r, err := fetchPeerReceipt(vk, p, *id, *cohort, *deadline)
		if err != nil {
			log.Fatalf("dkg: the exchange failed, so the pair is NOT verified: %v", err)
		}
		theirReceipts = append(theirReceipts, r)
	}
	// AND DO NOT EXIT UNTIL EVERY DECLARED PEER HAS OURS. The fetch above retries,
	// so neither side can deadlock waiting for the other to go first; this wait is
	// what stops the winner of the race from closing its listener while a peer is
	// still trying to fetch. EVERY peer, not "a peer": at three participants the
	// first finisher used to see the second finisher's fetch and exit while the
	// third was still finalising, reporting a correct unanimous share as failed.
	declared := make([]int, 0, len(peersByID))
	for pid := range peersByID {
		declared = append(declared, pid)
	}
	sort.Ints(declared)
	if !awaitReady("every declared peer fetched our receipt", *deadline, func() bool { return svc.ReceiptServedBy(declared) }) {
		log.Fatalf("dkg: we fetched every peer's receipt but peer(s) %v never fetched ours within %s — the exchange is one-sided, so the set is NOT verified", svc.ReceiptUnserved(declared), *deadline)
	}

	verdict, err := judgePair(receipt, theirReceipts)
	if err != nil {
		log.Fatalf("dkg: THE SET DID NOT AGREE — do not use this key: %v", err)
	}

	// ---- THE RECEIPT: what the other machine must agree with, now CHECKED here
	// rather than left to the operator's eye.
	rb, _ := json.Marshal(receipt)
	fmt.Println()
	fmt.Println("=== DKG RECEIPT — compared in code, not by eye ===")
	fmt.Printf("  participant : %d of %d (threshold %d)\n", *id, spec.Max, spec.Min)
	fmt.Printf("  cohort      : %s\n", *cohort)
	fmt.Printf("  spec hash   : %s\n", verdict.SpecHash)
	fmt.Printf("  transcript  : %s\n", verdict.Transcript)
	fmt.Printf("  GROUP KEY   : %s\n", verdict.GroupKey)
	fmt.Printf("  key written : %s\n", dest)
	fmt.Printf("  verdict     : %d receipt(s) verified and unanimous\n", len(verdict.Receipts))
	fmt.Printf("  receipt     : %s\n", rb)
	fmt.Println()
	fmt.Println("The set is VERIFIED: every receipt agrees on the group key, the spec hash")
	fmt.Println("and the round-1 transcript. A disagreement would have failed the ceremony.")
}

// denseIDs returns 1..n, the dense id space the signing tool requires
// (frost/src/main.rs num_of scans 1..=max).
func denseIDs(n int) []int {
	out := make([]int, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, i)
	}
	return out
}

func rosterLine(me string, peers map[int]dkgPeer) string {
	parts := []string{fmt.Sprintf("%s=self", shortHash(me))}
	for _, p := range peers {
		parts = append(parts, fmt.Sprintf("%s=peer%d@%s", shortHash(p.npub), p.id, p.addr))
	}
	return strings.Join(parts, " ")
}

// awaitReady polls a readiness predicate, so a slow peer is waited for rather
// than raced. A sleep long enough to be safe would be a guess; a poll is a fact.
func awaitReady(what string, limit time.Duration, ready func() bool) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if ready() {
			log.Printf("dkg: %s complete", what)
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

// pushUntilAccepted posts one round message to a peer, retrying until it is
// accepted or the deadline passes.
//
// WHY A RETRY. Each side binds its listener and pushes in the same breath, so
// across a real network the first push can arrive before the peer's listener is
// up — or before the mesh has learned that the port is open — and is refused.
// On loopback that race is always won, which is why it only shows up on two
// machines. A refused push is retried rather than fatal: a ceremony that dies on
// a sub-second startup race is not "rehearsed", it is lucky.
func pushUntilAccepted(what, url, path string, sk *btcec.PrivateKey, id int, body map[string]any, deadline time.Duration) error {
	until := time.Now().Add(deadline)
	var last error
	for {
		code, err := sendMeshRequest(dkgClient, url, path, sk, id, "", body, nil, time.Now())
		if err == nil && code == 200 {
			return nil
		}
		if err != nil {
			last = err
		} else {
			last = fmt.Errorf("refused (HTTP %d)", code)
		}
		if !time.Now().Before(until) {
			return fmt.Errorf("%s not accepted within %s: %w", what, deadline, last)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// pushAnnouncement sends our round-1 announcement to every peer, each request
// signed by us under our own participant id.
func pushAnnouncement(svc *dkgService, sk *btcec.PrivateKey, id int, peers map[int]dkgPeer, deadline time.Duration) error {
	ann, err := svc.Announcement()
	if err != nil {
		return err
	}
	body := map[string]any{"from": id, "ann": ann}
	for pid, p := range peers {
		if err := pushUntilAccepted("announcement", "http://"+p.addr+"/dkg/round1/accept", "/dkg/round1/accept", sk, id, body, deadline); err != nil {
			return fmt.Errorf("peer %d at %s: %w", pid, p.addr, err)
		}
	}
	return nil
}

// pushRound2 sends each peer the package ADDRESSED TO IT.
func pushRound2(svc *dkgService, sk *btcec.PrivateKey, id int, peers map[int]dkgPeer, outs map[int]json.RawMessage, deadline time.Duration) error {
	for to, pkg := range outs {
		p, ok := peers[to]
		if !ok {
			return fmt.Errorf("round 2 produced a package for %d, which is not a known peer", to)
		}
		body := map[string]any{"from": id, "package": pkg}
		if err := pushUntilAccepted("round-2 package", "http://"+p.addr+"/dkg/round2/accept", "/dkg/round2/accept", sk, id, body, deadline); err != nil {
			return fmt.Errorf("peer %d at %s: %w", to, p.addr, err)
		}
	}
	return nil
}

// dkgClient is the HTTP client for ceremony calls. The deadline is per-REQUEST
// (a whole ceremony can legitimately take minutes), and redirects are refused
// so a peer cannot point this node at another address.
var dkgClient = &http.Client{
	Timeout: 20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// cmdKeygen creates THIS machine's own validator identity: the verdict key that
// signs its round envelopes and its DKG receipts.
//
// WHY IT MUST BE LOCAL. `arena init` generates all four verdict keys on ONE
// machine, which is exactly what a distributed pairing cannot use: whoever runs
// it would hold every identity. So each box creates its own here, and only its
// PUBLIC key is ever exchanged.
//
// It refuses to overwrite an existing key. An identity that can be silently
// replaced is not an identity, and the peer's ACL entry — written against the
// old npub — would still look correct while no longer describing this node.
func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	root := fs.String("root", "run/chain", "chain root dir")
	id := fs.Int("id", 1, "this node's participant id (1-based)")
	force := fs.Bool("force", false, "replace an existing identity (destroys the old npub)")
	fs.Parse(args)

	if *id < 1 {
		log.Fatalf("keygen: -id must be >= 1")
	}
	home := homeOf(*root, *id-1)
	cfgDir := filepath.Join(home, "config")
	path := filepath.Join(cfgDir, "verdict_key.json")

	if _, err := os.Stat(path); err == nil && !*force {
		// Read the existing npub so the operator can see what this node already
		// is, rather than being told only that it failed.
		if vk, lerr := loadVerdictKey(path); lerr == nil {
			fmt.Printf("this node already has an identity: %s\n", NostrPubkeyHex(vk))
			fmt.Printf("  (use -force to replace it — that changes the npub and any ACL entry for it)\n")
			return
		}
		log.Fatalf("keygen: %s exists but does not load; use -force to replace it", path)
	}

	sk, err := btcec.NewPrivateKey()
	if err != nil {
		log.Fatalf("keygen: %v", err)
	}
	kb, err := json.MarshalIndent(verdictKeyFile{
		Pubkey: NostrPubkeyHex(sk),
		Secret: hex.EncodeToString(sk.Serialize()),
	}, "", " ")
	if err != nil {
		log.Fatalf("keygen: %v", err)
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		log.Fatalf("keygen: cannot create %s: %v", cfgDir, err)
	}
	if err := os.WriteFile(path, kb, 0o600); err != nil {
		log.Fatalf("keygen: cannot write %s: %v", path, err)
	}

	fmt.Println()
	fmt.Println("=== THIS NODE'S IDENTITY — exchange only the npub ===")
	fmt.Printf("  participant id : %d\n", *id)
	fmt.Printf("  verdict npub   : %s\n", NostrPubkeyHex(sk))
	fmt.Printf("  key written    : %s (0600)\n", path)
	fmt.Println()
	fmt.Println("Send the VERDICT NPUB to the other operator. Do NOT send the file.")
	fmt.Println("Note this is NOT your FIPS npub: FIPS identity is the host, the")
	fmt.Println("verdict key is the validator, and the pairing needs both.")
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
