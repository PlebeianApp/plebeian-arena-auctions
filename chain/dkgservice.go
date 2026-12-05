package main

// DKG DELIVERY — the service that carries a distributed ceremony across MACHINES.
//
// WHY THIS EXISTS. chain/dkgdistributed.go holds the round logic and
// chain/dkgunanime.go holds the unanimity check, but both have only ever run in
// ONE process. To pair two boxes, the rounds have to travel over the mesh, and
// the result has to be provable from receipts rather than from a coordinator's
// word. This file is that transport: a small HTTP service with three routes,
// reachable only over the FIPS mesh, on the same listener the arcna's mesh
// already uses.
//
// THE DESIGN CONSTRAINT THAT SHAPES THE API. A coordinator that can see a
// participant's round secret can reconstruct that participant's key share. So
// the API NEVER accepts or returns a secret:
//
//   /dkg/round1   POST {}                         -> {spec_hash, package}
//   /dkg/round2   POST {round1: {id: announce}}   -> {round2: {id: package}}
//   /dkg/final    POST {round1: ..., inbox: ...}  -> {spec_hash, transcript, group_key, receipt}
//
// Only PUBLIC packages cross the wire, and the receipt is the participant's own
// signed attestation of the key it derived. The coordinator collects receipts
// and hands them to tallyDKGReceipts; if the keys disagree, the ceremony failed
// and nobody gets to pick a winner.
//
// WHO MAY CALL. The mesh ACL admits the peer HOST; the signed envelope (A1)
// proves which VALIDATOR. Both matter, and this service requires the identity
// half: every request must arrive with a valid mesh envelope naming a roster
// validator, so a host admitted by the firewall cannot drive another
// validator's ceremony. If the envelope verification is unavailable the service
// refuses to start rather than run open — an unsigned DKG endpoint is a total
// compromise of the set it is building.
//
// WHAT THIS DOES NOT DO. It does not write the key file; the caller decides
// where its share lives. It does not commit anything on-chain. It does not
// decide whether the ceremony succeeded — that is the tally's job, from
// receipts, so a lying coordinator cannot declare success.
//
// SCOPE: this is the transport for a FRESH ceremony whose members are already
// configured and mutually admitted. Cohort storage, joining a running set and
// the membership fact are separate steps (STEP-4-PATH.md).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// dkgMaxBody bounds a request so a hostile peer cannot exhaust memory. A round
// payload is a few KB; 512 KiB is generous and still bounded.
const dkgMaxBody = 512 << 10

// dkgRoundTTL bounds how long a half-finished ceremony may sit in memory. A real
// ceremony takes seconds; anything longer means a member vanished, and holding
// half-ceremony state indefinitely is how a DoS works.
const dkgRoundTTL = 10 * time.Minute

// dkgService holds THIS participant's ceremony state. It is deliberately
// single-participant: one service instance == one member == one set of secrets.
type dkgService struct {
	mu   sync.Mutex
	id   int
	spec dkgSpec
	part *dkgParticipant

	// round1 is the full set of announcements this participant has seen, kept so
	// the later rounds can re-verify the same declaration. It never contains a
	// secret: dkgAnnounce carries a package only.
	round1 map[int]dkgAnnounce
	// inbox holds the round-2 packages ADDRESSED TO this participant, keyed by
	// sender. It is what the final round consumes.
	inbox  map[int]json.RawMessage
	opened time.Time
	done   bool

	// sk signs this participant's receipt; pub is its roster identity.
	sk  *btcec.PrivateKey
	pub string
	// receipt is this participant's signed attestation, published once the
	// ceremony finalises so the peer can fetch and verify it. It is what the
	// receipt exchange compares — see judgePair.
	receipt *dkgReceipt
	// served is the set of declared peers that have FETCHED our receipt, keyed by
	// their proven participant index. It is the exchange's rendezvous: a peer
	// fetches ours only after it has ours, so its presence means that peer has
	// finalised and is still listening. A SET, not a counter: at three or more
	// participants "someone fetched" and "everyone fetched" are different facts,
	// and a numeric rendezvous counts a duplicate fetch from one peer as another
	// peer arriving.
	served map[int]bool

	call func(string, any, any) error
	now  func() time.Time
}

// newDKGService starts one participant's side of a ceremony. It refuses to start
// without a signing key, because a receipt that is not signed cannot be tallied
// and an unsigned service would let a firewall-admitted host run a ceremony
// under an identity it does not hold.
func newDKGService(spec dkgSpec, id int, sk *btcec.PrivateKey, call func(string, any, any) error) (*dkgService, error) {
	if sk == nil {
		return nil, errors.New("dkg service: a signing key is required to attest the result")
	}
	if err := spec.check(); err != nil {
		return nil, err
	}
	part, err := newDKGParticipant(spec, id)
	if err != nil {
		return nil, err
	}
	return &dkgService{
		id:     id,
		spec:   spec,
		part:   part,
		round1: map[int]dkgAnnounce{},
		inbox:  map[int]json.RawMessage{},
		served: map[int]bool{},
		sk:     sk,
		pub:    NostrPubkeyHex(sk),
		call:   call,
		now:    time.Now,
	}, nil
}

// acceptRound2 records a round-2 package ADDRESSED TO this participant.
//
// The package is verified for shape only here — its cryptographic validity is
// checked by the tool in the final round, which is the only place that can. What
// matters at this boundary is that it came from a declared peer (proven by the
// envelope at the HTTP layer) and that it is not a duplicate that could shift
// the effective set.
func (s *dkgService) acceptRound2(from int, pkg json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return errors.New("dkg: this ceremony has already completed")
	}
	if s.expired() {
		return errors.New("dkg: the ceremony expired; restart it")
	}
	if from == s.id {
		return errors.New("dkg: a peer cannot deliver this participant's own package")
	}
	if !containsID(s.spec.Members, from) {
		return fmt.Errorf("dkg: participant %d is not a declared member", from)
	}
	if len(pkg) == 0 {
		return fmt.Errorf("dkg: round-2 package from %d is empty", from)
	}
	if prev, ok := s.inbox[from]; ok && string(prev) != string(pkg) {
		return fmt.Errorf("dkg: participant %d sent two different round-2 packages", from)
	}
	s.inbox[from] = pkg
	return nil
}

// Round1Ready reports whether every declared member's announcement is in, so a
// driver can poll rather than guess at a sleep.
func (s *dkgService) Round1Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.round1) != s.spec.Max {
		return false
	}
	for _, id := range s.spec.Members {
		if _, ok := s.round1[id]; !ok {
			return false
		}
	}
	return true
}

// InboxReady reports whether every declared peer's round-2 package is in.
func (s *dkgService) InboxReady() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.inbox) != s.spec.Max-1 {
		return false
	}
	for _, id := range s.spec.Members {
		if id == s.id {
			continue
		}
		if _, ok := s.inbox[id]; !ok {
			return false
		}
	}
	return true
}

// Announcement returns this participant's own round-1 announcement, for pushing
// to peers.
func (s *dkgService) Announcement() (dkgAnnounce, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ann, ok := s.round1[s.id]
	if !ok {
		return dkgAnnounce{}, errors.New("dkg: round 1 has not run")
	}
	return ann, nil
}

// Round2Push runs round 2 and returns the packages keyed by RECIPIENT, for the
// driver to push. Same computation as Round2, named for the push model.
func (s *dkgService) Round2Push() (map[int]json.RawMessage, error) {
	return s.Round2()
}

// FinalFromInbox runs the final round from the collected inbox. It is the
// symmetric entry point: every node reaches it the same way, with no leader.
func (s *dkgService) FinalFromInbox(cohort string) (dkgFinal, dkgReceipt, error) {
	s.mu.Lock()
	cp := make(map[int]json.RawMessage, len(s.inbox))
	for k, v := range s.inbox {
		cp[k] = v
	}
	s.mu.Unlock()
	return s.Final(cp, cohort)
}

// expired reports whether the ceremony has outlived dkgRoundTTL, so half-kept
// state is dropped rather than accumulating.
func (s *dkgService) expired() bool {
	return !s.opened.IsZero() && s.now().Sub(s.opened) > dkgRoundTTL
}

// Round1 runs this participant's own first round exactly once.
//
// It is idempotent rather than repeatable: the one-time nonce lives inside the
// ceremony, so running it twice would silently abandon the first secret. A caller
// that retries gets the SAME announcement back, which is what a flaky network
// needs; a caller that tries to start a second ceremony must be refused.
func (s *dkgService) Round1() (dkgAnnounce, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return dkgAnnounce{}, errors.New("dkg: this ceremony has already completed")
	}
	if s.expired() {
		return dkgAnnounce{}, errors.New("dkg: the ceremony expired; restart it")
	}
	if s.part.secret1 != nil {
		// Already run: hand back the same public announcement.
		return dkgAnnounce{SpecHash: s.spec.Hash(), Package: s.round1[s.id].Package}, nil
	}
	ann, err := s.part.Round1(s.call)
	if err != nil {
		return dkgAnnounce{}, err
	}
	s.round1[s.id] = ann
	if s.opened.IsZero() {
		s.opened = s.now()
	}
	return ann, nil
}

// acceptRound1 records a peer's announcement after validating it against THIS
// participant's declaration.
func (s *dkgService) acceptRound1(from int, ann dkgAnnounce) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return errors.New("dkg: this ceremony has already completed")
	}
	if s.expired() {
		return errors.New("dkg: the ceremony expired; restart it")
	}
	if from == s.id {
		return errors.New("dkg: a peer cannot announce on this participant's behalf")
	}
	if !containsID(s.spec.Members, from) {
		return fmt.Errorf("dkg: participant %d is not a declared member", from)
	}
	if prev, ok := s.round1[from]; ok && string(prev.Package) != string(ann.Package) {
		// A member that announces twice with DIFFERENT packages is equivocating.
		// Recording both would let a coordinator assemble two-rounded ceremonies;
		// refusing names it at the moment it happens.
		return fmt.Errorf("dkg: participant %d announced twice with different packages", from)
	}
	// VALIDATE BEFORE STORING. A stored announcement is later handed to
	// `others`, which is where the declaration check lives — but storing first
	// meant a sub-set announcement was ACCEPTED (200) and only refused hours
	// later at round 2. The whole point of the spec binding is to refuse it on
	// arrival, so the declaration is checked here, by name.
	want := s.spec.Hash()
	if ann.SpecHash != want {
		return fmt.Errorf("dkg: participant %d is running under declaration %s, but this one declared %s — the sets differ", from, shortHash(ann.SpecHash), shortHash(want))
	}
	if len(ann.Package) == 0 {
		return fmt.Errorf("dkg: round-1 package from %d is empty", from)
	}
	s.round1[from] = ann
	return nil
}

// Round2 runs this participant's second round once every declared peer has
// announced. It refuses early with a named reason rather than producing packages
// for a partial set.
func (s *dkgService) Round2() (map[int]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return nil, errors.New("dkg: this ceremony has already completed")
	}
	if s.expired() {
		return nil, errors.New("dkg: the ceremony expired; restart it")
	}
	if s.part.secret1 == nil {
		return nil, errors.New("dkg: round 1 has not run for this participant")
	}
	missing := make([]int, 0)
	for _, id := range s.spec.Members {
		if _, ok := s.round1[id]; !ok {
			missing = append(missing, id)
			continue
		}
	}
	if len(missing) != 0 {
		return nil, fmt.Errorf("dkg: still waiting for announcements from %v", missing)
	}
	return s.part.Round2(s.round1, s.call)
}

// Final runs the last round with this participant's inbox and returns its own
// group key plus a signed receipt. It is the only call that yields key material,
// and it yields only this participant's.
func (s *dkgService) Final(inbox map[int]json.RawMessage, cohort string) (dkgFinal, dkgReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return dkgFinal{}, dkgReceipt{}, errors.New("dkg: this ceremony has already completed")
	}
	if s.expired() {
		return dkgFinal{}, dkgReceipt{}, errors.New("dkg: the ceremony expired; restart it")
	}
	if s.part.secret2 == nil {
		return dkgFinal{}, dkgReceipt{}, errors.New("dkg: round 2 has not run for this participant")
	}
	f, err := s.part.Final(s.round1, inbox, "", s.call)
	if err != nil {
		return dkgFinal{}, dkgReceipt{}, err
	}
	r, err := signDKGReceipt(s.sk, cohort, s.spec, s.round1, s.id, f.GroupKey)
	if err != nil {
		return dkgFinal{}, dkgReceipt{}, err
	}
	s.done = true
	// PUBLISH, so the peer can fetch it in the exchange. Doing it here rather than
	// in the caller means no code path can finalise without the receipt becoming
	// available — the exchange cannot silently be skipped.
	s.receipt = &r
	return f, r, nil
}

// ---------------------------------------------------------------------------
// HTTP surface
// ---------------------------------------------------------------------------

// dkgServe registers the three ceremony routes on a mux.
//
// Every route requires a signed mesh envelope (A1) naming a roster validator, so
// the firewall's "which host" is joined by "which validator". A request without
// one is refused BEFORE any ceremony state is touched — the same ordering rule
// as /frost/commit, and for the same reason: a destructive call must never run
// on an unauthenticated request.
func dkgServe(mux *http.ServeMux, svc *dkgService, params func() Params) {
	mux.HandleFunc("/dkg/round1", func(w http.ResponseWriter, r *http.Request) {
		body, from, err := dkgAuth(w, r, "/dkg/round1", params)
		if err != nil {
			return
		}
		_ = body
		ann, err := svc.Round1()
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"participant": svc.id,
			"pubkey":      svc.pub,
			"spec_hash":   ann.SpecHash,
			"package":     ann.Package,
			"from":        from,
		})
	})

	mux.HandleFunc("/dkg/round1/accept", func(w http.ResponseWriter, r *http.Request) {
		body, from, err := dkgAuth(w, r, "/dkg/round1/accept", params)
		if err != nil {
			return
		}
		var req struct {
			From int         `json:"from"`
			Ann  dkgAnnounce `json:"ann"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad request"})
			return
		}
		// The envelope proves WHO called; a body claiming a different identity is
		// a peer speaking for another participant, which is exactly what the
		// envelope exists to prevent.
		if req.From != from {
			writeJSON(w, 401, map[string]string{"error": fmt.Sprintf("envelope names participant %d, body claims %d", from, req.From)})
			return
		}
		if err := svc.acceptRound1(from, req.Ann); err != nil {
			log.Printf("dkg: refused round-1 announcement from %d: %v", from, err)
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"accepted": from})
	})

	mux.HandleFunc("/dkg/round2", func(w http.ResponseWriter, r *http.Request) {
		_, from, err := dkgAuth(w, r, "/dkg/round2", params)
		if err != nil {
			return
		}
		outs, err := svc.Round2()
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error(), "from": fmt.Sprint(from)})
			return
		}
		byID := map[string]json.RawMessage{}
		for to, pkg := range outs {
			byID[fmt.Sprint(to)] = pkg
		}
		writeJSON(w, 200, map[string]any{"participant": svc.id, "round2": byID})
	})

	mux.HandleFunc("/dkg/round2/accept", func(w http.ResponseWriter, r *http.Request) {
		body, from, err := dkgAuth(w, r, "/dkg/round2/accept", params)
		if err != nil {
			return
		}
		var req struct {
			From    int             `json:"from"`
			Package json.RawMessage `json:"package"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad request"})
			return
		}
		if req.From != from {
			writeJSON(w, 401, map[string]string{"error": fmt.Sprintf("envelope names participant %d, body claims %d", from, req.From)})
			return
		}
		if err := svc.acceptRound2(from, req.Package); err != nil {
			log.Printf("dkg: refused round-2 package from %d: %v", from, err)
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"accepted": from})
	})

	// /dkg/receipt serves THIS participant's signed receipt so the peer can
	// complete the exchange. It carries no secret: a receipt is a signature over
	// the public terms (cohort, spec hash, transcript, group key, participant).
	// Until the ceremony finalises there is nothing to serve, so it says so
	// rather than answering an empty 200 that a peer would have to interpret.
	mux.HandleFunc("/dkg/receipt", func(w http.ResponseWriter, r *http.Request) {
		body, from, err := dkgAuth(w, r, "/dkg/receipt", params)
		if err != nil {
			return
		}
		var req struct {
			From   int    `json:"from"`
			Cohort string `json:"cohort"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad request"})
			return
		}
		svc.mu.Lock()
		rc := svc.receipt
		svc.mu.Unlock()
		if rc == nil {
			writeJSON(w, 409, map[string]string{"error": "this participant has not finalised yet, so it has no receipt to publish"})
			return
		}
		if req.Cohort != "" && req.Cohort != rc.Cohort {
			writeJSON(w, 409, map[string]string{"error": fmt.Sprintf("this receipt is for cohort %q, not %q", rc.Cohort, req.Cohort)})
			return
		}
		svc.mu.Lock()
		svc.served[from] = true
		svc.mu.Unlock()
		writeJSON(w, 200, map[string]any{"receipt": rc})
	})

	mux.HandleFunc("/dkg/final", func(w http.ResponseWriter, r *http.Request) {
		body, from, err := dkgAuth(w, r, "/dkg/final", params)
		if err != nil {
			return
		}
		var req struct {
			Inbox  map[int]json.RawMessage `json:"inbox"`
			Cohort string                  `json:"cohort"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad request"})
			return
		}
		if req.Cohort == "" {
			// The cohort is what binds a receipt to the set it is for; refusing an
			// empty one stops a receipt being reused across sets.
			writeJSON(w, 400, map[string]string{"error": "dkg: cohort id is required"})
			return
		}
		f, receipt, err := svc.Final(req.Inbox, req.Cohort)
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error(), "from": fmt.Sprint(from)})
			return
		}
		// NO key_package HERE. f.KeyPackage is this participant's SECRET material:
		// the tool's key package carries `signing_share`, a 64-hex private share
		// (confirmed by driving a real 2-of-2 through arena-frost). Returning it
		// means any roster-authenticated peer — exactly the party the shares exist
		// to be hidden from — can fetch our share on request, and a holder of both
		// shares signs ALONE, so the 2-of-2 would stop being a 2-of-2. The caller
		// needs the receipt and the public terms, not our secret. The documented
		// contract never included it either (see the route table above).
		writeJSON(w, 200, map[string]any{
			"participant": svc.id,
			"pubkey":      svc.pub,
			"spec_hash":   receipt.SpecHash,
			"transcript":  receipt.Transcript,
			"group_key":   f.GroupKey,
			"receipt":     receipt,
		})
	})
}

// dkgAuth reads and verifies the request, returning the body and the proven
// participant id. It writes the refusal itself and returns an error so callers
// simply return.
func dkgAuth(w http.ResponseWriter, r *http.Request, route string, params func() Params) ([]byte, int, error) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "POST only"})
		return nil, 0, errors.New("method")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, dkgMaxBody+1))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return nil, 0, err
	}
	if len(body) > dkgMaxBody {
		writeJSON(w, 413, map[string]string{"error": fmt.Sprintf("body over the %d byte limit", dkgMaxBody)})
		return nil, 0, errors.New("too large")
	}
	env, err := decodeMeshEnvelope(r)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": err.Error()})
		return nil, 0, err
	}
	if err := verifyMeshEnvelope(env, route, body, time.Now(), params()); err != nil {
		log.Printf("refuse %s: %v", route, err)
		writeJSON(w, 401, map[string]string{"error": err.Error()})
		return nil, 0, err
	}
	return body, env.Participant, nil
}
