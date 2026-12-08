package main

// ITEM 8 — the mesh address table is keyed by IDENTITY, not by list position.
//
// The defect these tests pin down: `-mesh-peers` was parsed into a FIXED
// FOUR-SLOT array and the coordinator dialled `peers[i]` for the i-th member of
// the cohort, so a cohort larger than four could never complete a round (its
// fifth member was reported "offline"), and a cohort whose member order differs
// from the flag order sent its round to the WRONG machine.
//
// These tests exercise the REAL path end to end: the coordinator
// (releaseCoordinator.Release), real signed mesh envelopes, the real
// /frost/commit and /frost/sign handlers on one httptest listener PER MACHINE,
// and the real arena-frost binary for the ceremony. Nothing in the signing path
// is faked except the ceremony's cost.
//
// "SEEN TO FAIL BEFORE THE CHANGE" for acceptance 1 is recorded in the item's
// report as a base-commit probe (chain/item8_baseline_probe_test.go, deleted
// before the commit): at base a five-entry flag is refused outright
// ("-mesh-peers takes at most 4 host:port entries, got 5") and a five-member
// cohort's round cannot aggregate even with four of the five machines up,
// because the fifth has no slot ("Validator 5: mesh envelope: no mesh address
// for peer 5"). This file uses the identity-keyed API, so at base it does not
// compile — which is a weaker form of the same evidence.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// ---------------------------------------------------------------------------
// Helpers

// meshPositionalTable is the LOCAL-DEVELOPMENT shape: bare host:port entries,
// addressed by position (slot i is participant i+1). This is what a single-host
// run uses and what the live four-machine deployment was written as.
func meshPositionalTable(t *testing.T, addrs ...string) *meshPeerTable {
	t.Helper()
	tbl, err := parseMeshPeers(strings.Join(addrs, ","))
	if err != nil {
		t.Fatalf("positional table %v: %v", addrs, err)
	}
	return tbl
}

// meshIdentityTable is the Item 8 shape: <roster pubkey>@<host:port> entries,
// addressed BY IDENTITY.
func meshIdentityTable(t *testing.T, entries ...string) *meshPeerTable {
	t.Helper()
	tbl, err := parseMeshPeers(strings.Join(entries, ","))
	if err != nil {
		t.Fatalf("identity table %v: %v", entries, err)
	}
	return tbl
}

// item8Ceremony runs a REAL n-of-min FROST ceremony with arena-frost. FROST
// rejects min=1, so a ceremony is at least 2-of-2.
func item8Ceremony(t *testing.T, n, min int) (keys []json.RawMessage, pkp json.RawMessage, groupKey string) {
	t.Helper()
	if os.Getenv("ARENA_FROST") == "" {
		t.Skip("ARENA_FROST is not set, so no real FROST ceremony can run")
	}
	var err error
	keys, pkp, groupKey, err = frostDKG(n, min)
	if err != nil {
		t.Fatalf("%d-of-%d ceremony: %v", min, n, err)
	}
	return keys, pkp, groupKey
}

// item8NewPeer is one MACHINE: its own home, its own roster identity, its own
// signing-session table (as every node has — a session table shared between
// machines is a test artefact, and `maxSessionsPerRelease` would refuse a
// five-member round because of it), and a listener wired to the REAL
// /frost/commit and /frost/sign handlers. It counts the requests it answers, so
// a test can prove WHICH machine a round reached rather than only that the round
// completed.
type item8Peer struct {
	home string
	sk   *btcec.PrivateKey
	pub  string
	srv  *httptest.Server

	mu      sync.Mutex
	commits int
	shares  int
}

func item8NewPeer(t *testing.T, app *App, sk *btcec.PrivateKey, idx int) *item8Peer {
	t.Helper()
	home := t.TempDir()
	myPub := NostrPubkeyHex(sk)
	pos := idx - 1
	ss := &frostSessions{m: map[string]frostSession{}}
	p := &item8Peer{home: home, sk: sk, pub: myPub}
	mux := http.NewServeMux()
	mux.HandleFunc("/frost/commit", func(w http.ResponseWriter, r *http.Request) {
		p.count(&p.commits)
		handleCommit(w, r, app, ss, pos, home, myPub, pos)
	})
	mux.HandleFunc("/frost/sign", func(w http.ResponseWriter, r *http.Request) {
		p.count(&p.shares)
		handleShare(w, r, app, ss, pos, home, myPub, pos)
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *item8Peer) count(field *int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	*field++
}

func (p *item8Peer) counts() (commits, shares int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commits, p.shares
}

func (p *item8Peer) addr() string { return strings.TrimPrefix(p.srv.URL, "http://") }

// item8Coordinator builds a coordinator over LIVE committed Params with an
// explicit address table.
func item8Coordinator(app *App, sk *btcec.PrivateKey, tbl *meshPeerTable) *releaseCoordinator {
	return &releaseCoordinator{
		params: func() Params {
			var p Params
			app.Read(func(s *State) { p = s.Params })
			return p
		},
		bidCohort: func(bidID string) (Cohort, error) { return cohortForBid(app, bidID) },
		peers:     tbl,
		client:    &http.Client{Timeout: 10 * time.Second},
		sk:        sk,
		id:        1,
	}
}

// item8CohortFor commits a cohort of the given machines to app state, in the
// given ORDER (which is the order the round addresses them in), and makes it the
// chain-level roster too — the shape a chain has before it repoints.
func item8CohortFor(app *App, id string, threshold int, members []ValidatorKey, gk string, pkp json.RawMessage) Cohort {
	c := Cohort{ID: id, Members: members, Threshold: threshold, Max: len(members), GroupKey: gk, FrostPublic: pkp, CreatedH: 5, Mint: mintBundleOf(app.st.Params)}
	app.st.Params.GroupKey = gk
	app.st.Params.Threshold = threshold
	app.st.Params.FrostPublic = pkp
	app.st.Params.Validators = members
	app.st.Params.Cohorts = []Cohort{c}
	return c
}

// ---------------------------------------------------------------------------
// Acceptance 1: a FIVE-member cohort is addressable, and the round reaches all
// five. This is the case that was impossible before Item 8.

func TestItem8Acc1FiveMemberCohortIsAddressable(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item8Ceremony(t, 5, 5)

	peers := make([]*item8Peer, 0, 5)
	members := make([]ValidatorKey, 0, 5)
	for i := 0; i < 5; i++ {
		p := item8NewPeer(t, app, newKey(t), i+1)
		peers = append(peers, p)
		members = append(members, ValidatorKey{Pubkey: p.pub, Name: fmt.Sprintf("v%d", i+1), Index: i + 1})
	}
	// 5-of-5: every member must be reached in BOTH rounds, so unanimity is the
	// proof that all five are addressable rather than merely three of them.
	item8CohortFor(app, "cohort-1", 5, members, gk, pkp)
	app.st.Bids[bidEv.ID].Cohort = "cohort-1"
	for i, p := range peers {
		item3WriteShare(t, p.home, "cohort-1", gk, keys[i])
	}
	finalize(t, app, 12, tNow+2)

	entries := make([]string, 0, 5)
	for _, p := range peers {
		entries = append(entries, p.pub+"@"+p.addr())
	}
	tbl := meshIdentityTable(t, entries...)
	if len(tbl.addresses()) != 5 {
		t.Fatalf("the table holds %d addresses, want the five named machines", len(tbl.addresses()))
	}

	rc := item8Coordinator(app, peers[0].sk, tbl)
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-1"})
	if code != 200 {
		t.Fatalf("a five-member cohort must complete its round: code=%d error=%q refusals=%v", code, res.Error, res.Refusals)
	}
	if len(res.Cosigners) != 5 {
		t.Fatalf("cosigners = %v, want all five members", res.Cosigners)
	}
	if len(res.Refusals) != 0 {
		t.Fatalf("a complete five-member round must have no refusals: %v", res.Refusals)
	}
	for i, p := range peers {
		commits, shares := p.counts()
		if commits != 1 || shares != 1 {
			t.Fatalf("machine %d (%s) answered %d commits / %d shares, want 1/1: the round did not reach every member", i+1, shortHex(p.pub), commits, shares)
		}
	}
	// The aggregate is a real FROST signature under the COHORT's key.
	bid := app.st.Bids[bidEv.ID]
	_, outs, err := app.st.settlementOutputs(bid, "refund")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256Sum(sigAllMessage(bid.Proofs, outs))
	if !schnorrVerifyHash(h[:], gk, res.Signature) {
		t.Fatal("the five-member aggregate does not verify under the cohort's key")
	}
	if res.GroupKey != gk {
		t.Fatalf("group key = %s, want the cohort's %s", shortHex(res.GroupKey), shortHex(gk))
	}
}

// ---------------------------------------------------------------------------
// Acceptance 2: a RE-INDEXED cohort is addressed correctly — by identity, not by
// luck. The machines are the same; the cohort's member order is the reverse of
// the flag order (the flag is written in chain-index order, the cohort sorts by
// the members' own Index).

func TestItem8Acc2ReIndexedCohortIsAddressedByIdentity(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item8Ceremony(t, 5, 5)

	peers := make([]*item8Peer, 0, 5)
	for i := 0; i < 5; i++ {
		peers = append(peers, item8NewPeer(t, app, newKey(t), i+1))
	}
	// The COHORT lists them in the REVERSE order of the flag: participant 1 is
	// the machine the flag names LAST.
	members := make([]ValidatorKey, 0, 5)
	for i, p := range peers {
		members = append([]ValidatorKey{{Pubkey: p.pub, Name: fmt.Sprintf("v%d", 5-i), Index: 5 - i}}, members...)
	}
	item8CohortFor(app, "cohort-2", 5, members, gk, pkp)
	app.st.Bids[bidEv.ID].Cohort = "cohort-2"
	// The DKG numbering is the COHORT's: the machine at cohort position i holds
	// key package i (that is what `arena dkg -peer <i>:<npub>:<host>` writes).
	// peers[j] sits at cohort position 5-j.
	for i, p := range peers {
		item3WriteShare(t, p.home, "cohort-2", gk, keys[len(peers)-1-i])
	}
	finalize(t, app, 12, tNow+2)

	// The flag: chain-index order, i.e. the order the machines are listed in —
	// which is exactly NOT the cohort's order.
	flagOrder := make([]string, 0, 5)
	for _, p := range peers {
		flagOrder = append(flagOrder, p.addr())
	}

	// (a) BY IDENTITY: every member resolves to its own machine.
	entries := make([]string, 0, 5)
	for i, p := range peers {
		entries = append(entries, p.pub+"@"+flagOrder[i])
	}
	rc := item8Coordinator(app, peers[0].sk, meshIdentityTable(t, entries...))
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-2"})
	if code != 200 {
		t.Fatalf("a re-indexed cohort must be addressed by identity: code=%d error=%q refusals=%v", code, res.Error, res.Refusals)
	}
	if len(res.Cosigners) != 5 {
		t.Fatalf("cosigners = %v, want all five", res.Cosigners)
	}
	for i, p := range peers {
		if commits, shares := p.counts(); commits != 1 || shares != 1 {
			t.Fatalf("machine %d (%s) answered %d commits / %d shares, want 1/1", i+1, shortHex(p.pub), commits, shares)
		}
	}

	// (b) THE CONTROL: the SAME machines, the same order, addressed by POSITION
	// (the old table) — the round reaches the WRONG machine and is refused by
	// name. This is what makes (a) identity addressing rather than luck, and it
	// is Item 3's FIX E refusal, still exactly as reachable.
	pos := item8Coordinator(app, peers[0].sk, meshPositionalTable(t, flagOrder...))
	code2, res2 := pos.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-2"})
	if code2 == 200 {
		t.Fatal("a positionally addressed re-indexed cohort produced a signature: the mis-address is not detected")
	}
	if !strings.Contains(res2.Error, "mis-addressed") {
		t.Fatalf("the control must be refused as a mis-address: %q", res2.Error)
	}
	member1 := members[0]
	machine1 := ""
	for _, p := range peers {
		if strings.EqualFold(p.pub, member1.Pubkey) {
			machine1 = p.pub
		}
	}
	if !strings.Contains(res2.Error, shortHex(machine1)) {
		t.Fatalf("the mis-address refusal must name the identity the cohort expected (%s): %q", shortHex(member1.Pubkey), res2.Error)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 3: a member with NO ADDRESS fails BY NAME — naming the identity,
// never "offline" and never a bare position.

func TestItem8Acc3MemberWithNoAddressFailsByName(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item8Ceremony(t, 3, 3)

	peers := make([]*item8Peer, 0, 3)
	members := make([]ValidatorKey, 0, 3)
	for i := 0; i < 3; i++ {
		p := item8NewPeer(t, app, newKey(t), i+1)
		peers = append(peers, p)
		members = append(members, ValidatorKey{Pubkey: p.pub, Name: fmt.Sprintf("v%d", i+1), Index: i + 1})
	}
	item8CohortFor(app, "cohort-3", 3, members, gk, pkp)
	app.st.Bids[bidEv.ID].Cohort = "cohort-3"
	for i, p := range peers {
		item3WriteShare(t, p.home, "cohort-3", gk, keys[i])
	}
	finalize(t, app, 12, tNow+2)

	missing := members[2].Pubkey

	// (a) the identity form: two members named, the third left out.
	rc := item8Coordinator(app, peers[0].sk, meshIdentityTable(t,
		peers[0].pub+"@"+peers[0].addr(),
		peers[1].pub+"@"+peers[1].addr(),
	))
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-3"})
	if code == 200 {
		t.Fatal("a cohort with an unaddressable member must not produce a signature")
	}
	if !strings.Contains(res.Error, missing) {
		t.Fatalf("the refusal must name the unaddressed IDENTITY %s: %q", missing, res.Error)
	}
	if !strings.Contains(res.Error, "no mesh address") {
		t.Fatalf("the refusal must say the address is missing: %q", res.Error)
	}
	if strings.Contains(res.Error, "offline") {
		t.Fatalf("the refusal was flattened to %q: %q", "offline", res.Error)
	}
	if strings.Contains(res.Error, "peer 3") {
		t.Fatalf("the refusal still names a POSITION rather than an identity: %q", res.Error)
	}
	// The two machines that ARE addressed were reached: the fault is one
	// missing address, not a dead round.
	if commits, _ := peers[0].counts(); commits != 1 {
		t.Fatalf("machine 1 answered %d commits, want 1: the addressed members must still be reached", commits)
	}

	// (b) the POSITIONAL form (the single-host default) is padded with loopback
	// slots up to four — unchanged from base — so the member past BOTH the named
	// addresses and the four defaults is refused BY IDENTITY: never "peer 5",
	// never "offline". The identity form above is taken LITERALLY (no padding),
	// which is what makes a missing entry a named fault rather than a dial to
	// 127.0.0.1.
	if len(meshIdentityTable(t, peers[0].pub+"@"+peers[0].addr()).positional) != 0 {
		t.Fatal("an identity-form flag must not be padded with loopback defaults")
	}
	big := Cohort{ID: "cohort-big", Threshold: 2, Max: 5}
	for i := 0; i < 5; i++ {
		big.Members = append(big.Members, ValidatorKey{Pubkey: NostrPubkeyHex(newKey(t)), Name: fmt.Sprintf("v%d", i+1), Index: i + 1})
	}
	pos := meshPositionalTable(t, "10.0.0.1:7101", "10.0.0.2:7101", "10.0.0.3:7101", "10.0.0.4:7101")
	for i := 0; i < 4; i++ {
		addr, err := pos.addrFor(big, i)
		if err != nil {
			t.Fatalf("positional participant %d must resolve to its named address: %v", i+1, err)
		}
		if addr != fmt.Sprintf("10.0.0.%d:7101", i+1) {
			t.Fatalf("positional participant %d resolved to %s", i+1, addr)
		}
	}
	_, err := pos.addrFor(big, 4)
	if err == nil {
		t.Fatal("the fifth member must be refused: the four-positional table has no fifth address")
	}
	if !strings.Contains(err.Error(), big.Members[4].Pubkey) {
		t.Fatalf("the refusal must name the IDENTITY: %v", err)
	}
	if strings.Contains(err.Error(), "peer 5") || strings.Contains(err.Error(), "offline") {
		t.Fatalf("the refusal must not fall back to a position or a reachability word: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 4: a malformed entry and an unknown identity are refused BY NAME,
// with the offending token quoted — and the cap on the number of entries is gone.

func TestItem8Acc4MalformedEntryAndUnknownIdentityRefusedByName(t *testing.T) {
	// (a) malformed entries, each refused with its own token quoted.
	bad := []string{
		"127.0.0.1",                                  // no port
		"not-a-pubkey@127.0.0.1:7101",                // identity is not hex
		strings.Repeat("ab", 31) + "@127.0.0.1:7101", // identity is 62 hex, not a 32-byte key
		strings.Repeat("ab", 32) + "@nonsense",       // no host:port
		strings.Repeat("ab", 32) + "@:7101",          // no host
	}
	for _, token := range bad {
		_, err := parseMeshPeers(token)
		if err == nil {
			t.Fatalf("entry %q parsed, want a named refusal", token)
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", token)) {
			t.Fatalf("the refusal must quote the offending token %q: %v", token, err)
		}
	}

	// (b) the same identity twice: which address would win is not something the
	// operator should have to guess.
	dup := strings.Repeat("ab", 32)
	if _, err := parseMeshPeers(dup + "@127.0.0.1:7101," + dup + "@127.0.0.1:7102"); err == nil {
		t.Fatal("the same identity named twice must be refused, not resolved last-wins")
	}

	// (c) no cap: five, eight and sixteen entries all parse (membershipMaxMembers
	// is 16 and the transport must not be the short leg).
	for _, n := range []int{5, 8, 16} {
		entries := make([]string, 0, n)
		for i := 0; i < n; i++ {
			entries = append(entries, fmt.Sprintf("%064x@10.0.0.%d:7101", i+1, i+1))
		}
		tbl, err := parseMeshPeers(strings.Join(entries, ","))
		if err != nil {
			t.Fatalf("%d entries were refused: %v", n, err)
		}
		if got := len(tbl.addresses()); got != n {
			t.Fatalf("%d entries produced %d addresses", n, got)
		}
	}

	// (d) an identity the committed chain does not hold is refused BY NAME, with
	// the token quoted, before any peer is contacted — and the refusal leaves
	// committed state byte-identical.
	app, _, _, bidEv := dueRefundApp(t)
	a, b := newKey(t), newKey(t)
	members := []ValidatorKey{
		{Pubkey: NostrPubkeyHex(a), Name: "v1", Index: 1},
		{Pubkey: NostrPubkeyHex(b), Name: "v2", Index: 2},
	}
	item8CohortFor(app, "cohort-4", 2, members, "02"+strings.Repeat("11", 32), nil)
	app.st.Bids[bidEv.ID].Cohort = "cohort-4"
	finalize(t, app, 12, tNow+2)

	stranger := strings.Repeat("cd", 32)
	unknownToken := stranger + "@127.0.0.1:7101"
	tbl := meshIdentityTable(t,
		members[0].Pubkey+"@127.0.0.1:7101",
		members[1].Pubkey+"@127.0.0.1:7102",
		unknownToken,
	)
	params := committedParams(app)
	if err := tbl.validateIdentities(params); err == nil {
		t.Fatal("an entry naming an identity no committed roster holds must be refused")
	} else if !strings.Contains(err.Error(), fmt.Sprintf("%q", unknownToken)) || !strings.Contains(err.Error(), stranger) {
		t.Fatalf("the refusal must quote the offending entry and name the identity: %v", err)
	}

	canonical := app.st.canonical()
	before, err := json.Marshal(app.st.Params)
	if err != nil {
		t.Fatal(err)
	}
	rc := item8Coordinator(app, a, tbl)
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-4"})
	if code != 409 {
		t.Fatalf("code = %d, want 409 for an unknown identity in -mesh-peers", code)
	}
	if !strings.Contains(res.Error, unknownToken) {
		t.Fatalf("the release refusal must quote the offending token %s: %q", unknownToken, res.Error)
	}
	if !bytes.Equal(canonical, app.st.canonical()) {
		t.Fatal("an addressing refusal must leave State.canonical() byte-identical")
	}
	after, err := json.Marshal(app.st.Params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("an addressing refusal must leave json.Marshal(Params) byte-identical")
	}

	// (e) an entry naming an identity of ANOTHER committed cohort is legitimate:
	// a chain that has repointed still releases escrows bound to the old cohort,
	// so the check is "the chain holds this identity", not "this release's
	// cohort holds it". Getting this wrong would refuse a correct configuration.
	app2, _, _, bid2 := dueRefundApp(t)
	keys, pkp, gk := item8Ceremony(t, 2, 2)
	p1 := item8NewPeer(t, app2, newKey(t), 1)
	p2 := item8NewPeer(t, app2, newKey(t), 2)
	old := []ValidatorKey{{Pubkey: p1.pub, Name: "v1", Index: 1}, {Pubkey: p2.pub, Name: "v2", Index: 2}}
	item8CohortFor(app2, "cohort-1", 2, old, gk, pkp)
	app2.st.Params.Cohorts = append(app2.st.Params.Cohorts, Cohort{
		ID: "cohort-2", Members: append(append([]ValidatorKey{}, old...),
			ValidatorKey{Pubkey: stranger, Name: "v3", Index: 3}),
		Threshold: 2, Max: 3, GroupKey: gk, CreatedH: 50, Mint: mintBundleOf(app2.st.Params),
	})
	app2.st.Bids[bid2.ID].Cohort = "cohort-1"
	item3WriteShare(t, p1.home, "cohort-1", gk, keys[0])
	item3WriteShare(t, p2.home, "cohort-1", gk, keys[1])
	finalize(t, app2, 12, tNow+2)

	tbl2 := meshIdentityTable(t,
		p1.pub+"@"+p1.addr(),
		p2.pub+"@"+p2.addr(),
		stranger+"@127.0.0.1:7103",
	)
	if err := tbl2.validateIdentities(committedParams(app2)); err != nil {
		t.Fatalf("an identity committed in ANOTHER cohort must be accepted: %v", err)
	}
	rc2 := item8Coordinator(app2, p1.sk, tbl2)
	if code, res := rc2.Release(SignReq{Bid: bid2.ID, Outcome: "refund", Cohort: "cohort-1"}); code != 200 {
		t.Fatalf("a release under an older cohort must still complete with a newer cohort's addresses in the flag: code=%d error=%q", code, res.Error)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 5: the SINGLE-HOST DEFAULT is unchanged. With no -mesh-peers the
// table is the four loopback listeners, addressed POSITIONALLY — that default is
// a local-development convenience, and it is positional by definition.

func TestItem8Acc5SingleHostDefaultUnchanged(t *testing.T) {
	want := []string{"127.0.0.1:7101", "127.0.0.1:7102", "127.0.0.1:7103", "127.0.0.1:7104"}
	if got := defaultMeshPeers(); got != strings.Join(want, ",") {
		t.Fatalf("defaultMeshPeers() = %q, want the four loopback listeners", got)
	}
	// The default string and an EMPTY flag both produce exactly that table.
	for _, raw := range []string{"", " ", defaultMeshPeers()} {
		tbl, err := parseMeshPeers(raw)
		if err != nil {
			t.Fatalf("-mesh-peers %q: %v", raw, err)
		}
		if got := tbl.addresses(); !slices.Equal(got, want) {
			t.Fatalf("-mesh-peers %q resolved %v, want %v", raw, got, want)
		}
		if len(tbl.entries) != 0 {
			t.Fatalf("-mesh-peers %q names identities; the local default is positional by definition: %v", raw, tbl.entries)
		}
	}

	// Resolution is positional: slot i is participant i+1, for a two-member and
	// a four-member local chain.
	mk := func(n int) Cohort {
		c := Cohort{ID: "cohort-1", Threshold: n, Max: n}
		for i := 0; i < n; i++ {
			c.Members = append(c.Members, ValidatorKey{Pubkey: NostrPubkeyHex(newKey(t)), Name: fmt.Sprintf("v%d", i+1), Index: i + 1})
		}
		return c
	}
	tbl, err := parseMeshPeers("")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 4} {
		c := mk(n)
		for i := 0; i < n; i++ {
			addr, err := tbl.addrFor(c, i)
			if err != nil {
				t.Fatalf("%d-member chain, participant %d: %v", n, i+1, err)
			}
			if addr != want[i] {
				t.Fatalf("%d-member chain, participant %d resolved %s, want %s", n, i+1, addr, want[i])
			}
		}
	}
	// A FIFTH member has no loopback default and no identity entry: refused by
	// name, naming the identity — never silently sent somewhere.
	c5 := mk(5)
	if _, err := tbl.addrFor(c5, 4); err == nil {
		t.Fatal("a fifth member must not resolve to a loopback default")
	} else if !strings.Contains(err.Error(), c5.Members[4].Pubkey) {
		t.Fatalf("the refusal must name the identity: %v", err)
	}

	// The dev-mode gate still sees a loopback default, and still refuses a
	// deployed (non-loopback) list in dev.
	if !meshPeersAreLoopback(defaultMeshPeers()) || !meshPeersAreLoopback("") {
		t.Fatal("the single-host default must stay loopback-only for the dev gate")
	}
	if meshPeersAreLoopback("10.0.0.1:7101") {
		t.Fatal("a non-loopback peer list must not pass the dev gate")
	}

	// LIVE: a four-member local chain on the positional shape the default
	// produces behaves exactly as before — every member reached, one round.
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item8Ceremony(t, 4, 4)
	peers := make([]*item8Peer, 0, 4)
	members := make([]ValidatorKey, 0, 4)
	for i := 0; i < 4; i++ {
		p := item8NewPeer(t, app, newKey(t), i+1)
		peers = append(peers, p)
		members = append(members, ValidatorKey{Pubkey: p.pub, Name: fmt.Sprintf("v%d", i+1), Index: i + 1})
	}
	item8CohortFor(app, "cohort-1", 4, members, gk, pkp)
	app.st.Bids[bidEv.ID].Cohort = "cohort-1"
	addrs := make([]string, 0, 4)
	for i, p := range peers {
		item3WriteShare(t, p.home, "cohort-1", gk, keys[i])
		addrs = append(addrs, p.addr())
	}
	finalize(t, app, 12, tNow+2)

	rc := item8Coordinator(app, peers[0].sk, meshPositionalTable(t, addrs...))
	code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-1"})
	if code != 200 || len(res.Cosigners) != 4 {
		t.Fatalf("a four-member positional round: code=%d cosigners=%v error=%q", code, res.Cosigners, res.Error)
	}
	for i, p := range peers {
		if commits, shares := p.counts(); commits != 1 || shares != 1 {
			t.Fatalf("machine %d answered %d commits / %d shares, want 1/1", i+1, commits, shares)
		}
	}
}

// ---------------------------------------------------------------------------
// Acceptance 6: EQUIVALENCE on the live shape — a chain whose cohort is a
// POSITIONAL PREFIX of the roster. The identity table and the positional table
// must resolve every member of that cohort to the SAME machine.

func TestItem8Acc6PositionalPrefixBehavesIdentically(t *testing.T) {
	app, _, _, bidEv := dueRefundApp(t)
	keys, pkp, gk := item8Ceremony(t, 3, 3)

	peers := make([]*item8Peer, 0, 4)
	members := make([]ValidatorKey, 0, 4)
	for i := 0; i < 4; i++ {
		p := item8NewPeer(t, app, newKey(t), i+1)
		peers = append(peers, p)
		members = append(members, ValidatorKey{Pubkey: p.pub, Name: fmt.Sprintf("v%d", i+1), Index: i + 1})
	}
	// The COHORT is the first three of the four-machine roster (the live case):
	// its members are a positional PREFIX. The chain-level roster still holds all
	// four identities, which is what makes the fourth flag entry legitimate.
	prefix := members[:3]
	item8CohortFor(app, "cohort-1", 3, prefix, gk, pkp)
	app.st.Params.Validators = members
	app.st.Bids[bidEv.ID].Cohort = "cohort-1"
	addrs := make([]string, 0, 4)
	entries := make([]string, 0, 4)
	for i, p := range peers {
		addrs = append(addrs, p.addr())
		entries = append(entries, p.pub+"@"+p.addr())
		if i < 3 {
			item3WriteShare(t, p.home, "cohort-1", gk, keys[i])
		}
	}
	finalize(t, app, 12, tNow+2)

	positional := meshPositionalTable(t, addrs...)
	identity := meshIdentityTable(t, entries...)
	c, err := committedParams(app).releaseCohort("cohort-1")
	if err != nil {
		t.Fatal(err)
	}
	for i := range prefix {
		gotPos, err := positional.addrFor(c, i)
		if err != nil {
			t.Fatalf("positional participant %d: %v", i+1, err)
		}
		gotID, err := identity.addrFor(c, i)
		if err != nil {
			t.Fatalf("identity participant %d: %v", i+1, err)
		}
		if gotPos != gotID {
			t.Fatalf("participant %d resolves to %s positionally and %s by identity: the two tables must agree on a positional prefix", i+1, gotPos, gotID)
		}
		if gotPos != addrs[i] {
			t.Fatalf("participant %d resolved to %s, want %s", i+1, gotPos, addrs[i])
		}
	}

	// Both tables complete the same round, with the same cosigners.
	for _, tc := range []struct {
		name string
		tbl  *meshPeerTable
	}{{"positional", positional}, {"identity", identity}} {
		for _, p := range peers {
			p.mu.Lock()
			p.commits, p.shares = 0, 0
			p.mu.Unlock()
		}
		rc := item8Coordinator(app, peers[0].sk, tc.tbl)
		code, res := rc.Release(SignReq{Bid: bidEv.ID, Outcome: "refund", Cohort: "cohort-1"})
		if code != 200 || len(res.Cosigners) != 3 {
			t.Fatalf("%s table: code=%d cosigners=%v error=%q", tc.name, code, res.Cosigners, res.Error)
		}
		for i, p := range peers {
			commits, shares := p.counts()
			want := 0
			if i < 3 {
				want = 1
			}
			if commits != want || shares != want {
				t.Fatalf("%s table: machine %d answered %d commits / %d shares, want %d/%d (the cohort is a prefix of the roster)", tc.name, i+1, commits, shares, want, want)
			}
		}
	}
}
