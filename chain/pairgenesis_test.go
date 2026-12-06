package main

// Stage B tests: the JOINT GENESIS and its exchange.  Written BEFORE
// pairgenesis.go and the Stage B command paths exist, so the first run fails to
// COMPILE -- that is stated plainly in the report and is not behavioural
// evidence.  The behavioural run is the one after implementation; the extra
// evidence for the hash gate is the mutation probe recorded in the report
// (deleting the digest comparison in ParsePairAccept / ReceivePairGenesis makes
// TestPairAcceptRefusesATamperedGenesisByName and
// TestReceivePairGenesisRefusesTamperedGenesisByName fail by name).
//
// WHAT THESE TESTS EXIST TO CATCH:
//  1. the joiner's PRIVATE consensus key crossing the wire.  Every event a
//     pairing command publishes is grepped for the private scalar of both
//     homes, in hex and in the base64 wire form the key file itself uses.
//  2. a genesis whose bytes do not hash to the digest the accept named --
//     refused by name, on both the inline and the mesh path.
//  3. adoption of a genesis that does not name OUR consensus key, or that
//     would overwrite an existing identity or chain.  Refused by name.
//  4. the programme's recurring defect class: an accept that answers our
//     request but was signed by somebody other than the announcer is refused
//     by name (pair_accept_not_ours), not silently adopted.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

// ---------------------------------------------------------------------------
// Fixtures.

// testPairParty makes a real ed25519 consensus identity for one party.
func testPairParty(t *testing.T, name string) (PairParty, ed25519.PrivKey) {
	t.Helper()
	priv := ed25519.GenPrivKey()
	return PairParty{ConsensusPubkey: hex.EncodeToString(priv.PubKey().Bytes()), Name: name}, priv
}

// pairHomes returns two fresh validator homes plus the verdict keys that sign
// their pairing events.
type pairHomes struct {
	root, aHome, bHome string
	aKeyPath, bKeyPath string
	aSk, bSk           *btcec.PrivateKey
	aNpub, bNpub       string
}

func newPairHomes(t *testing.T) *pairHomes {
	t.Helper()
	root := t.TempDir()
	h := &pairHomes{
		root: root, aHome: filepath.Join(root, "a"), bHome: filepath.Join(root, "b"),
		aKeyPath: filepath.Join(root, "a", "verdict_key.json"),
		bKeyPath: filepath.Join(root, "b", "verdict_key.json"),
	}
	h.aSk, _ = newNostrKey(t)
	h.bSk, _ = newNostrKey(t)
	writeVerdictKeyFile(t, h.aKeyPath, h.aSk)
	writeVerdictKeyFile(t, h.bKeyPath, h.bSk)
	h.aNpub = testNpub(t)
	h.bNpub = testNpub(t)
	return h
}

// (r *pairRecorder) snapshot is the relay's retained events, safe to call from
// the goroutine running the joiner's waiting request.
func (r *pairRecorder) snapshot() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

// waitForKind polls the in-memory relay until an event of kind appears.
func waitForKind(t *testing.T, relay *pairRecorder, kind int) Event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range relay.snapshot() {
			if ev.Kind == kind {
				return ev
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no kind-%d event was published", kind)
	return Event{}
}

// jointGenesisBytes is the bytes CometBFT itself would write: cmtjson encodes
// 64-bit fields as strings, so encoding/json is NOT interchangeable here.  Every
// test that feeds bytes to the parser goes through this helper.
func jointGenesisBytes(t *testing.T, gen *types.GenesisDoc) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "genesis.json")
	if err := gen.SaveAs(path); err != nil {
		t.Fatalf("save genesis: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---------------------------------------------------------------------------
// The genesis itself: both parties, power 10, deterministic.

func TestPairFormJointGenesisNamesBothPartiesAtPowerTen(t *testing.T) {
	a, _ := testPairParty(t, "validator-a")
	b, _ := testPairParty(t, "validator-b")

	gen, err := FormJointGenesis(nil, []PairParty{a, b}, "pair-test", tNow)
	if err != nil {
		t.Fatalf("form joint genesis: %v", err)
	}
	if gen.ChainID != "pair-test" {
		t.Fatalf("chain id = %q, want pair-test", gen.ChainID)
	}
	if len(gen.Validators) != 2 {
		t.Fatalf("genesis names %d validators, want 2", len(gen.Validators))
	}
	want := map[string]string{a.ConsensusPubkey: "validator-a", b.ConsensusPubkey: "validator-b"}
	for _, v := range gen.Validators {
		got := hex.EncodeToString(v.PubKey.Bytes())
		name, ok := want[got]
		if !ok {
			t.Fatalf("genesis names an unknown consensus key %s", got)
		}
		if v.Power != pairValidatorPower {
			t.Fatalf("validator %s has power %d, want %d", name, v.Power, pairValidatorPower)
		}
		if v.Name != name {
			t.Fatalf("validator %s carries name %q", got, v.Name)
		}
	}
	if gen.GenesisTime.Unix() != tNow {
		t.Fatalf("genesis time = %s, want the accept's at %d", gen.GenesisTime, tNow)
	}
}

// The order the caller passes the parties in must not change a byte: the
// genesis is transported, but a re-formation (retry, template change) has to
// be reproducible.
func TestPairFormJointGenesisIsDeterministicAcrossPartyOrder(t *testing.T) {
	a, _ := testPairParty(t, "validator-a")
	b, _ := testPairParty(t, "validator-b")
	dir := t.TempDir()

	first, err := FormJointGenesis(nil, []PairParty{a, b}, "pair-test", tNow)
	if err != nil {
		t.Fatalf("form joint genesis: %v", err)
	}
	firstPath := filepath.Join(dir, "first.json")
	firstRaw, err := WriteJointGenesis(firstPath, first)
	if err != nil {
		t.Fatalf("write first: %v", err)
	}
	second, err := FormJointGenesis(nil, []PairParty{b, a}, "pair-test", tNow)
	if err != nil {
		t.Fatalf("form joint genesis (reversed): %v", err)
	}
	secondRaw, err := WriteJointGenesis(filepath.Join(dir, "second.json"), second)
	if err != nil {
		t.Fatalf("write second: %v", err)
	}
	if !bytes.Equal(firstRaw, secondRaw) {
		t.Fatalf("genesis depends on party order:\n%s\n%s", firstRaw, secondRaw)
	}
}

// A template (an `arena init` genesis) supplies the chain's committed shape:
// the joint genesis keeps its chain id, consensus params and app state and
// replaces ONLY the validator set.
func TestPairFormJointGenesisKeepsTheTemplatesChainAndAppState(t *testing.T) {
	a, _ := testPairParty(t, "validator-a")
	b, _ := testPairParty(t, "validator-b")
	template := &types.GenesisDoc{
		ChainID:         "templated-chain",
		GenesisTime:     time.Unix(tNow-100, 0).UTC(),
		ConsensusParams: types.DefaultConsensusParams(),
		AppState:        json.RawMessage(`{"mintUrl":"https://mint.example","threshold":2}`),
		Validators: []types.GenesisValidator{
			{PubKey: ed25519.GenPrivKey().PubKey(), Power: 10, Name: "old-1"},
			{PubKey: ed25519.GenPrivKey().PubKey(), Power: 10, Name: "old-2"},
			{PubKey: ed25519.GenPrivKey().PubKey(), Power: 10, Name: "old-3"},
			{PubKey: ed25519.GenPrivKey().PubKey(), Power: 10, Name: "old-4"},
		},
	}
	gen, err := FormJointGenesis(template, []PairParty{a, b}, "", tNow)
	if err != nil {
		t.Fatalf("form from template: %v", err)
	}
	if gen.ChainID != "templated-chain" {
		t.Fatalf("chain id = %q, the template's must be kept", gen.ChainID)
	}
	if string(gen.AppState) != string(template.AppState) {
		t.Fatalf("app state = %s, want the template's %s", gen.AppState, template.AppState)
	}
	if !gen.GenesisTime.Equal(template.GenesisTime) {
		t.Fatalf("genesis time = %s, want the template's %s", gen.GenesisTime, template.GenesisTime)
	}
	if len(gen.Validators) != 2 {
		t.Fatalf("genesis names %d validators, want exactly the 2 parties", len(gen.Validators))
	}
}

func TestPairFormJointGenesisRefusesTheSameKeyTwice(t *testing.T) {
	a, _ := testPairParty(t, "validator-a")
	_, err := FormJointGenesis(nil, []PairParty{a, a}, "pair-test", tNow)
	if !errors.Is(err, ErrPairBadConsensusKey) {
		t.Fatalf("two parties with one key: err = %v, want pair_bad_consensus_key", err)
	}
}

// ---------------------------------------------------------------------------
// Inline transport: the accept carries the genesis, and the parser verifies it.

func TestPairAcceptCarriesTheGenesisInlineAndVerifiesIt(t *testing.T) {
	f := newPairFixture(t)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)
	a, _ := testPairParty(t, "validator-a")
	b, _ := testPairParty(t, "validator-b")
	gen, err := FormJointGenesis(nil, []PairParty{a, b}, "pair-test", tNow)
	if err != nil {
		t.Fatalf("form genesis: %v", err)
	}
	genesis := jointGenesisBytes(t, gen)
	if len(genesis) > pairGenesisInlineMaxBytes {
		t.Fatalf("test genesis is %d bytes, over the %d inline cap", len(genesis), pairGenesisInlineMaxBytes)
	}

	ev, err := BuildPairAcceptEventWithGenesis(f.sk, request.ID, genesis, tNow+1)
	if err != nil {
		t.Fatalf("build accept with genesis: %v", err)
	}
	if len(ev.Content) > pairContentMaxBytes {
		t.Fatalf("inline accept is %d bytes, over the %d-byte content bound", len(ev.Content), pairContentMaxBytes)
	}
	accept, err := ParsePairAccept(ev)
	if err != nil {
		t.Fatalf("parse accept with genesis: %v", err)
	}
	if !bytes.Equal(accept.Genesis, genesis) {
		t.Fatalf("accept genesis = %d bytes, want the %d served", len(accept.Genesis), len(genesis))
	}
	if accept.GenesisSHA256 != genesisSHA256Hex(genesis) {
		t.Fatalf("accept digest = %q, want the genesis's own hash", accept.GenesisSHA256)
	}
}

// A hand-crafted accept whose digest and genesis disagree is the exact hole a
// receiver would fall into if it trusted the relay's bytes.  Refused by name.
func TestPairAcceptRefusesATamperedGenesisByName(t *testing.T) {
	f := newPairFixture(t)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)
	good := []byte(`{"chain_id":"pair-test","validators":["a","b"]}`)
	bad := []byte(`{"chain_id":"pair-test","validators":["a","c"]}`)
	sum := sha256.Sum256(good)

	ev := signedPairEvent(t, f.sk, KindPairAccept, PairAcceptContent{
		Schema: PairAcceptSchema, RequestID: request.ID, RosterPubkey: f.roster,
		GenesisSHA256: hex.EncodeToString(sum[:]),
		GenesisB64:    base64.StdEncoding.EncodeToString(bad),
		At:            tNow,
	}, tNow)

	_, err := ParsePairAccept(ev)
	if !errors.Is(err, ErrPairGenesisHashMismatch) {
		t.Fatalf("tampered inline genesis: err = %v, want pair_genesis_hash_mismatch", err)
	}
	if !strings.Contains(err.Error(), "pair_genesis_hash_mismatch") {
		t.Fatalf("refusal does not name pair_genesis_hash_mismatch: %v", err)
	}
	if !strings.Contains(err.Error(), genesisSHA256Hex(bad)) || !strings.Contains(err.Error(), hex.EncodeToString(sum[:])) {
		t.Fatalf("refusal names neither the tampered hash nor the declared digest: %v", err)
	}
}

// A genesis over the inline cap must never be embedded; the command falls back
// to the mesh, so the builder refuses rather than truncating.
func TestPairAcceptRefusesToInlineAGenesisOverTheCap(t *testing.T) {
	f := newPairFixture(t)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)
	_, err := BuildPairAcceptEventWithGenesis(f.sk, request.ID,
		bytes.Repeat([]byte("x"), pairGenesisInlineMaxBytes+1), tNow+1)
	if !errors.Is(err, ErrPairGenesisUnreadable) || !strings.Contains(err.Error(), "pair_genesis_unreadable") {
		t.Fatalf("over-cap genesis: err = %v, want pair_genesis_unreadable", err)
	}
}

// The pending-pairs view the waiting joiner reads must carry the bytes it must
// verify, not only the digest.
func TestPairPendingViewCarriesTheInlineGenesis(t *testing.T) {
	f := newPairFixture(t)
	announce, announceEvent := f.announce(t, tNow)
	request, requestEvent := f.request(t, announce.ID, tNow+1)
	a, _ := testPairParty(t, "validator-a")
	b, _ := testPairParty(t, "validator-b")
	gen, _ := FormJointGenesis(nil, []PairParty{a, b}, "pair-test", tNow)
	genesis := jointGenesisBytes(t, gen)
	acceptEvent, err := BuildPairAcceptEventWithGenesis(f.sk, request.ID, genesis, tNow+2)
	if err != nil {
		t.Fatalf("build accept: %v", err)
	}

	rows := PendingPairs([]Event{announceEvent, requestEvent, *acceptEvent})
	if len(rows) != 1 || len(rows[0].Requests) != 1 || len(rows[0].Requests[0].Accepts) != 1 {
		t.Fatalf("pending view did not aggregate announce/request/accept: %+v", rows)
	}
	if !bytes.Equal(rows[0].Requests[0].Accepts[0].Genesis, genesis) {
		t.Fatalf("pending accept carries %d genesis bytes, want %d",
			len(rows[0].Requests[0].Accepts[0].Genesis), len(genesis))
	}
	// And over the /pairs JSON itself: []byte is base64 on the wire, and the
	// waiting joiner reads it back through the same encoder.
	wire, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	var round []PendingPair
	if err := json.Unmarshal(wire, &round); err != nil {
		t.Fatalf("the /pairs JSON does not round-trip: %v", err)
	}
	if !bytes.Equal(round[0].Requests[0].Accepts[0].Genesis, genesis) {
		t.Fatal("the inline genesis did not survive the /pairs JSON round-trip")
	}
}

// ---------------------------------------------------------------------------
// The joiner's home: verify, refuse tampering, never overwrite.

func TestReceivePairGenesisRefusesTamperedGenesisByName(t *testing.T) {
	home := t.TempDir()
	ourPub, err := ensurePairConsensusKey(home)
	if err != nil {
		t.Fatalf("generate joiner key: %v", err)
	}
	other, _ := testPairParty(t, "validator-a")
	gen, err := FormJointGenesis(nil, []PairParty{other,
		PairParty{ConsensusPubkey: ourPub, Name: "validator-b"}}, "pair-test", tNow)
	if err != nil {
		t.Fatalf("form genesis: %v", err)
	}
	genesis := jointGenesisBytes(t, gen)
	digest := genesisSHA256Hex(genesis)

	tampered := bytes.Replace(genesis, []byte(`"pair-test"`), []byte(`"pair-evil"`), 1)
	if bytes.Equal(tampered, genesis) {
		t.Fatal("the test failed to tamper with the genesis")
	}
	err = ReceivePairGenesis(home, tampered, digest, other.ConsensusPubkey)
	if !errors.Is(err, ErrPairGenesisHashMismatch) || !strings.Contains(err.Error(), "pair_genesis_hash_mismatch") {
		t.Fatalf("tampered genesis: err = %v, want pair_genesis_hash_mismatch", err)
	}
	if _, err := os.Stat(pairHomeGenesisPath(home)); err == nil {
		t.Fatal("a tampered genesis was written to the joiner's home")
	}
}

func TestReceivePairGenesisRefusesAGenesisThatIsNotOurs(t *testing.T) {
	home := t.TempDir()
	if _, err := ensurePairConsensusKey(home); err != nil {
		t.Fatalf("generate joiner key: %v", err)
	}
	a, _ := testPairParty(t, "validator-a")
	b, _ := testPairParty(t, "validator-b")
	gen, _ := FormJointGenesis(nil, []PairParty{a, b}, "pair-test", tNow) // names neither of ours
	genesis := jointGenesisBytes(t, gen)

	err := ReceivePairGenesis(home, genesis, genesisSHA256Hex(genesis), a.ConsensusPubkey)
	if !errors.Is(err, ErrPairIdentityExists) || !strings.Contains(err.Error(), "pair_identity_exists") {
		t.Fatalf("genesis without our key: err = %v, want pair_identity_exists", err)
	}
	if _, err := os.Stat(pairHomeGenesisPath(home)); err == nil {
		t.Fatal("a genesis that names another identity was written")
	}
}

// The joint genesis must name BOTH parties: our key AND the consensus key the
// announcer published.  A genesis naming us beside a third key would give the
// chain's other vote to somebody we never asked to pair with.
func TestReceivePairGenesisRefusesAGenesisNamingAnotherPeer(t *testing.T) {
	home := t.TempDir()
	ourPub, err := ensurePairConsensusKey(home)
	if err != nil {
		t.Fatal(err)
	}
	announced, _ := testPairParty(t, "validator-a")
	stranger, _ := testPairParty(t, "validator-c")
	gen, _ := FormJointGenesis(nil, []PairParty{stranger,
		PairParty{ConsensusPubkey: ourPub, Name: "validator-b"}}, "pair-test", tNow)
	genesis := jointGenesisBytes(t, gen)

	err = ReceivePairGenesis(home, genesis, genesisSHA256Hex(genesis), announced.ConsensusPubkey)
	if !errors.Is(err, ErrPairGenesisNotOurs) || !strings.Contains(err.Error(), "pair_genesis_not_ours") {
		t.Fatalf("genesis naming a third key: err = %v, want pair_genesis_not_ours", err)
	}
	if _, err := os.Stat(pairHomeGenesisPath(home)); err == nil {
		t.Fatal("a genesis naming a third validator was written")
	}
}

func TestReceivePairGenesisRefusesToOverwriteAnExistingGenesis(t *testing.T) {
	home := t.TempDir()
	ourPub, err := ensurePairConsensusKey(home)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := testPairParty(t, "validator-a")
	gen, _ := FormJointGenesis(nil, []PairParty{other,
		PairParty{ConsensusPubkey: ourPub, Name: "validator-b"}}, "pair-test", tNow)
	genesis := jointGenesisBytes(t, gen)

	if err := os.MkdirAll(filepath.Dir(pairHomeGenesisPath(home)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pairHomeGenesisPath(home), []byte(`{"existing":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	err = ReceivePairGenesis(home, genesis, genesisSHA256Hex(genesis), other.ConsensusPubkey)
	if !errors.Is(err, ErrPairGenesisExists) || !strings.Contains(err.Error(), "pair_genesis_exists") {
		t.Fatalf("existing genesis: err = %v, want pair_genesis_exists", err)
	}
	got, _ := os.ReadFile(pairHomeGenesisPath(home))
	if string(got) != `{"existing":true}` {
		t.Fatalf("an existing genesis was overwritten: %s", got)
	}
}

// A home whose identity file cannot be read is refused by name, mirroring
// bootstrap_identity_unreadable -- the joiner must know which key it holds
// before it publishes a request or adopts a genesis.
func TestPairRequestRefusesAnUnreadableIdentity(t *testing.T) {
	h := newPairHomes(t)
	if err := os.MkdirAll(filepath.Dir(pairHomeKeyPath(h.bHome)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pairHomeKeyPath(h.bHome), []byte("not a cometbft key"), 0o600); err != nil {
		t.Fatal(err)
	}
	relay := &pairRecorder{}
	err := runPairRequest(pairRequestOpts{
		KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome, ValidatorName: "validator-b",
		Relay: "ws://relay.example", NodeURL: "http://node", At: tNow + 1,
	}, &bytes.Buffer{}, relay.publish, func(context.Context, string) ([]PendingPair, error) { return nil, nil })
	if !errors.Is(err, ErrPairIdentityUnreadable) || !strings.Contains(err.Error(), "pair_identity_unreadable") {
		t.Fatalf("unreadable identity: err = %v, want pair_identity_unreadable", err)
	}
	if n := len(relay.snapshot()); n != 0 {
		t.Fatalf("a refused request published %d events", n)
	}
}

// ---------------------------------------------------------------------------
// Mesh transport: larger genesis is served from the node, digest stays on the
// relay, and the served bytes are still verified.

func TestPairGenesisHandlerServesAndGates(t *testing.T) {
	home := t.TempDir()
	genesis := []byte(`{"chain_id":"pair-test","validators":[]}`)
	if err := os.MkdirAll(filepath.Dir(pairHomeGenesisPath(home)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pairHomeGenesisPath(home), genesis, 0o600); err != nil {
		t.Fatal(err)
	}
	handler := pairGenesisHandler(home, []string{"10.0.0.1:7101"})

	req := httptest.NewRequest(http.MethodGet, "/pair/genesis", nil)
	req.RemoteAddr = "127.0.0.1:55555"
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), genesis) {
		t.Fatalf("loopback fetch = %d %q, want 200 with the genesis", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/pair/genesis", nil)
	req.RemoteAddr = "203.0.113.7:55555"
	rec = httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "pair_genesis_not_a_peer") {
		t.Fatalf("stranger fetch = %d %q, want 403 pair_genesis_not_a_peer", rec.Code, rec.Body.String())
	}
}

// The digest-only accept is what a large genesis uses; the joiner must fetch
// the bytes from the node and refuse a tampered file by name.
func TestPairRequestFetchesGenesisFromTheMeshAndRefusesTampering(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	var out bytes.Buffer
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
	}, &out, relay.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, err := ParsePairAnnounce(&relay.snapshot()[0])
	if err != nil {
		t.Fatal(err)
	}
	request, err := runPairRequestOnce(t, func(context.Context, string) ([]PendingPair, error) {
		return PendingPairs(relay.snapshot()), nil
	}, announce.ID, h.bHome, h.bKeyPath, h.bNpub, "validator-b", tNow+1)
	if err != nil {
		t.Fatalf("pair-request: %v", err)
	}

	// The initiator forms the genesis and serves it; the accept names only the
	// digest.
	aPub, _ := ensurePairConsensusKey(h.aHome)
	bPub, _ := resolveConsensusPubkey("", pairHomeKeyPath(h.bHome))
	gen, _ := FormJointGenesis(nil, []PairParty{
		{ConsensusPubkey: aPub, Name: "validator-a"},
		{ConsensusPubkey: bPub, Name: "validator-b"}}, "pair-test", tNow)
	genesis := jointGenesisBytes(t, gen)
	digest := genesisSHA256Hex(genesis)
	if err := os.MkdirAll(filepath.Dir(pairHomeGenesisPath(h.aHome)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pairHomeGenesisPath(h.aHome), genesis, 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(pairGenesisHandler(h.aHome, nil))
	defer server.Close()

	acceptEvent, err := BuildPairAcceptEvent(h.aSk, request.ID, digest, tNow+2)
	if err != nil {
		t.Fatal(err)
	}
	accept, err := ParsePairAccept(acceptEvent)
	if err != nil {
		t.Fatal(err)
	}
	rows := PendingPairs([]Event{*acceptEvent})
	_ = rows
	fetch := func(_ context.Context, _ string) ([]PendingPair, error) {
		return []PendingPair{{
			AnnounceID: announce.ID, Signer: announce.Signer, RosterPubkey: announce.RosterPubkey,
			Requests: []PendingPairRequest{{RequestID: request.ID, Accepts: []PendingPairAccept{{
				AcceptID: accept.ID, Signer: accept.Signer, RosterPubkey: accept.RosterPubkey,
				GenesisSHA256: accept.GenesisSHA256, At: accept.At,
			}}}},
		}}, nil
	}
	if err := receivePairGenesis(h.bHome, "http://node", server.URL, request.ID, announce.RosterPubkey,
		announce.ConsensusPubkey, time.Millisecond, 2*time.Second, fetch, nil); err != nil {
		t.Fatalf("wait for mesh genesis: %v", err)
	}
	got, err := os.ReadFile(pairHomeGenesisPath(h.bHome))
	if err != nil || !bytes.Equal(got, genesis) {
		t.Fatalf("joiner did not write the served genesis: %v", err)
	}

	// Tamper with the file the initiator serves; a second joiner must refuse.
	h2 := filepath.Join(h.root, "b2")
	if _, err := ensurePairConsensusKey(h2); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(genesis, []byte(`"pair-test"`), []byte(`"pair-evil"`), 1)
	if err := os.WriteFile(pairHomeGenesisPath(h.aHome), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReceivePairGenesis(h2, tampered, digest, aPub); !errors.Is(err, ErrPairGenesisHashMismatch) ||
		!strings.Contains(err.Error(), "pair_genesis_hash_mismatch") {
		t.Fatalf("tampered mesh genesis: err = %v, want pair_genesis_hash_mismatch", err)
	}
	if _, err := os.Stat(pairHomeGenesisPath(h2)); err == nil {
		t.Fatal("a tampered mesh genesis was written")
	}
}

// ---------------------------------------------------------------------------
// Command refusals: existing chain, not ours, forged accept.

func TestPairAcceptRefusesToOverwriteAnExistingGenesis(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	if err := os.MkdirAll(filepath.Dir(pairHomeGenesisPath(h.aHome)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pairHomeGenesisPath(h.aHome), []byte(`{"existing":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	req := signedPairEvent(t, h.bSk, KindPairRequest, PairRequestContent{
		Schema: PairRequestSchema, RespondsTo: strings.Repeat("ab", 32), RosterPubkey: hex.EncodeToString(h.bSk.PubKey().SerializeCompressed()[1:]),
		FIPSPubkey: fipsHexOf(t, h.bNpub), ConsensusPubkey: strings.Repeat("3c", 32),
		ValidatorName: "validator-b", At: tNow,
	}, tNow)
	_ = req
	err := runPairAccept(pairAcceptOpts{
		KeyPath: h.aKeyPath, RequestID: strings.Repeat("ab", 32), Home: h.aHome,
		FormGenesis: true, NodeURL: "http://node", Relay: "ws://relay.example", At: tNow + 1,
	}, &bytes.Buffer{}, relay.publish, func(context.Context, string) ([]PendingPair, error) { return nil, nil })
	if !errors.Is(err, ErrPairGenesisExists) || !strings.Contains(err.Error(), "pair_genesis_exists") {
		t.Fatalf("accept over an existing genesis: err = %v, want pair_genesis_exists", err)
	}
	if n := len(relay.snapshot()); n != 0 {
		t.Fatalf("a refused accept published %d events", n)
	}
}

func TestPairAcceptRequiresTheRequestToAnswerOurAnnounce(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome,
		ValidatorName: "validator-b", Relay: "ws://relay.example", At: tNow,
	}, &bytes.Buffer{}, relay.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, _ := ParsePairAnnounce(&relay.snapshot()[0])
	// A request answering B's announce, signed by A.  A may not accept it on
	// behalf of B's announce.
	reqEvent, err := BuildPairRequestEvent(h.aSk, announce.ID, h.aNpub, strings.Repeat("3c", 32), "validator-a", tNow+1)
	if err != nil {
		t.Fatal(err)
	}
	req, err := ParsePairRequest(reqEvent)
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(context.Context, string) ([]PendingPair, error) {
		return PendingPairs([]Event{relay.snapshot()[0], *reqEvent}), nil
	}
	err = runPairAccept(pairAcceptOpts{
		KeyPath: h.aKeyPath, RequestID: req.ID, Home: h.aHome,
		FormGenesis: true, NodeURL: "http://node", Relay: "ws://relay.example", At: tNow + 2,
	}, &bytes.Buffer{}, relay.publish, fetch)
	if !errors.Is(err, ErrPairRequestNotOurs) || !strings.Contains(err.Error(), "pair_request_not_ours") {
		t.Fatalf("accept of a request to another announce: err = %v, want pair_request_not_ours", err)
	}
}

func TestPairRequestWaitRefusesAnAcceptSignedByAStranger(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	view := func(context.Context, string) ([]PendingPair, error) { return PendingPairs(relay.snapshot()), nil }
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
	}, &bytes.Buffer{}, relay.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, _ := ParsePairAnnounce(&relay.snapshot()[0])
	if err := runPairRequest(pairRequestOpts{
		KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome, ValidatorName: "validator-b",
		RespondsTo: announce.ID, Relay: "ws://relay.example", NodeURL: "http://node", At: tNow + 1,
	}, &bytes.Buffer{}, relay.publish, view); err != nil {
		t.Fatalf("pair-request: %v", err)
	}
	reqEvent := waitForKind(t, relay, KindPairRequest)
	request, err := ParsePairRequest(&reqEvent)
	if err != nil {
		t.Fatal(err)
	}
	// A stranger signs an accept for our request.  It parses (it names ITS OWN
	// roster key) but it is not the announcer we asked.
	strangerSk, stranger := newNostrKey(t)
	ev := signedPairEvent(t, strangerSk, KindPairAccept, PairAcceptContent{
		Schema: PairAcceptSchema, RequestID: request.ID, RosterPubkey: stranger,
		GenesisSHA256: strings.Repeat("cd", 32), At: tNow + 2,
	}, tNow+2)
	rows := PendingPairs([]Event{relay.snapshot()[0], reqEvent, *ev})
	fetch := func(context.Context, string) ([]PendingPair, error) { return rows, nil }

	err = receivePairGenesis(h.bHome, "http://node", "http://node", request.ID, announce.RosterPubkey,
		announce.ConsensusPubkey, time.Millisecond, time.Second, fetch, nil)
	if !errors.Is(err, ErrPairAcceptNotOurs) || !strings.Contains(err.Error(), "pair_accept_not_ours") {
		t.Fatalf("accept from a stranger: err = %v, want pair_accept_not_ours", err)
	}
	if _, err := os.Stat(pairHomeGenesisPath(h.bHome)); err == nil {
		t.Fatal("a stranger's accept was adopted")
	}
}

// ---------------------------------------------------------------------------
// THE ACCEPTANCE RUN: two fresh roots, only the pairing commands, one host.

func TestPairFlowTwoRootsFormByteIdenticalGenesisWithDistinctKeys(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	var out bytes.Buffer
	fetch := func(_ context.Context, _ string) ([]PendingPair, error) {
		return PendingPairs(relay.snapshot()), nil
	}

	// 1. A announces it is available.  -home makes it generate its consensus
	//    keypair LOCALLY; only the public half is published.
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
	}, &out, relay.publish, fetch); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, err := ParsePairAnnounce(&relay.snapshot()[0])
	if err != nil {
		t.Fatal(err)
	}
	aPub, err := resolveConsensusPubkey("", pairHomeKeyPath(h.aHome))
	if err != nil {
		t.Fatalf("read A's consensus key: %v", err)
	}
	if announce.ConsensusPubkey != aPub {
		t.Fatalf("announce pubkey = %q, want A's local key %q", announce.ConsensusPubkey, aPub)
	}

	// 2. B sees the announce, asks to be linked, generates its OWN consensus
	//    keypair locally, and waits for the accept.
	done := make(chan error, 1)
	go func() {
		done <- runPairRequest(pairRequestOpts{
			KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome, ValidatorName: "validator-b",
			RespondsTo: announce.ID, Relay: "ws://relay.example", NodeURL: "http://node",
			At: tNow + 1, Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 5 * time.Second,
		}, &bytes.Buffer{}, relay.publish, fetch)
	}()
	reqEvent := waitForKind(t, relay, KindPairRequest)
	request, err := ParsePairRequest(&reqEvent)
	if err != nil {
		t.Fatal(err)
	}
	bPub, err := resolveConsensusPubkey("", pairHomeKeyPath(h.bHome))
	if err != nil {
		t.Fatalf("read B's consensus key: %v", err)
	}
	if request.ConsensusPubkey != bPub {
		t.Fatalf("request pubkey = %q, want B's local key %q", request.ConsensusPubkey, bPub)
	}

	// 3. A accepts: forms the joint genesis naming both public keys, writes
	//    its own home, and publishes the digest (inline here, it fits).
	if err := runPairAccept(pairAcceptOpts{
		KeyPath: h.aKeyPath, RequestID: request.ID, Home: h.aHome,
		FormGenesis: true, NodeURL: "http://node", Relay: "ws://relay.example", At: tNow + 2,
		// Stage B's fixture forms the minimal `{}` app state on purpose; Stage E's
		// -mint path is covered by pairboot_test.go.
		AllowEmptyAppState: true,
	}, &out, relay.publish, fetch); err != nil {
		t.Fatalf("pair-accept: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("joiner waiting for the accept: %v", err)
	}

	// 1a. Byte-identical genesis, same hash.
	aRaw, err := os.ReadFile(pairHomeGenesisPath(h.aHome))
	if err != nil {
		t.Fatalf("A's genesis: %v", err)
	}
	bRaw, err := os.ReadFile(pairHomeGenesisPath(h.bHome))
	if err != nil {
		t.Fatalf("B's genesis: %v", err)
	}
	if !bytes.Equal(aRaw, bRaw) {
		t.Fatalf("the two roots' genesis files differ:\n%s\n%s", aRaw, bRaw)
	}
	if got, want := genesisSHA256Hex(bRaw), genesisSHA256Hex(aRaw); got != want {
		t.Fatalf("genesis hashes differ: %s vs %s", got, want)
	}
	t.Logf("joint genesis: %d bytes, sha256 %s (identical on both roots)", len(aRaw), genesisSHA256Hex(aRaw))
	t.Logf("consensus keys: A %s, B %s (distinct)", aPub, bPub)

	// 1b. Both parties are CometBFT validators at power 10.
	doc, err := types.GenesisDocFromFile(pairHomeGenesisPath(h.aHome))
	if err != nil {
		t.Fatalf("the joint genesis is not a valid CometBFT genesis: %v", err)
	}
	if len(doc.Validators) != 2 {
		t.Fatalf("genesis names %d validators, want 2", len(doc.Validators))
	}
	named := map[string]bool{}
	for _, v := range doc.Validators {
		named[hex.EncodeToString(v.PubKey.Bytes())] = true
		if v.Power != pairValidatorPower {
			t.Fatalf("validator power = %d, want %d", v.Power, pairValidatorPower)
		}
	}
	if !named[aPub] || !named[bPub] {
		t.Fatalf("genesis names %v, want A %s and B %s", named, aPub, bPub)
	}

	// 2. Distinct private validator keys.
	aKeyRaw, err := os.ReadFile(pairHomeKeyPath(h.aHome))
	if err != nil {
		t.Fatal(err)
	}
	bKeyRaw, err := os.ReadFile(pairHomeKeyPath(h.bHome))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(aKeyRaw, bKeyRaw) {
		t.Fatal("the two roots share a priv_validator_key.json")
	}
	if aPub == bPub {
		t.Fatal("the two roots share a consensus public key")
	}

	// 3. NO PRIVATE KEY ON THE WIRE: every published event, in hex and in the
	//    base64 form the key files themselves use.
	secrets := pairSecrets(t, pairHomeKeyPath(h.aHome), pairHomeKeyPath(h.bHome))
	if err := pairWireLeak(relay.snapshot(), secrets); err != nil {
		t.Fatal(err)
	}
}

// pairWireLeak is the acceptance check for "no private key ever crosses the
// wire", kept separate so it can be shown to CATCH a planted secret: a detector
// that cannot fail is worse than no test.
func pairWireLeak(events []Event, secrets []string) error {
	for _, ev := range events {
		content := ev.Content
		lower := strings.ToLower(content)
		for _, secret := range secrets {
			if secret == "" {
				continue
			}
			if strings.Contains(content, secret) || strings.Contains(lower, strings.ToLower(secret)) {
				return fmt.Errorf("a published kind-%d event carries a private consensus key: %s", ev.Kind, content)
			}
		}
		for _, forbidden := range []string{"priv_key", "priv_validator_key", "private"} {
			if strings.Contains(lower, forbidden) {
				return fmt.Errorf("a published kind-%d event carries %q: %s", ev.Kind, forbidden, content)
			}
		}
	}
	return nil
}

// The leak detector must SEE a planted secret, or the acceptance run proves
// nothing.  A signed event carrying the key file's own base64 value is the
// exact shape a careless implementation would publish.
func TestPairWireLeakDetectorCatchesAPlantedSecret(t *testing.T) {
	sk, _ := newNostrKey(t)
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
	ev, err := SignEvent(sk, KindPairAnnounce, `{"leak":"`+secret+`"}`, nil, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := pairWireLeak([]Event{*ev}, []string{secret}); err == nil {
		t.Fatal("the wire-leak detector did not see a planted private key")
	}
	if err := pairWireLeak([]Event{*ev}, []string{strings.Repeat("00", 32)}); err != nil {
		t.Fatalf("the detector refused a table with no leak: %v", err)
	}
}

// pairSecrets reads the private scalars out of the two key files in every
// encoding a leak could use: hex (content is hex-heavy) and base64 (the file's
// own wire form).
func pairSecrets(t *testing.T, paths ...string) []string {
	t.Helper()
	var out []string
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f struct {
			PrivKey struct {
				Value string `json:"value"`
			} `json:"priv_key"`
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		priv, err := base64.StdEncoding.DecodeString(f.PrivKey.Value)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f.PrivKey.Value, hex.EncodeToString(priv))
	}
	return out
}

// runPairRequestOnce publishes a request and returns the parsed event without
// waiting.  It is the joiner's side of the setup in the transport tests.
func runPairRequestOnce(t *testing.T, view pairPendingFetch, respondsTo, home, keyPath, npub, name string, at int64) (*PairRequest, error) {
	t.Helper()
	recorder := &pairRecorder{}
	if err := runPairRequest(pairRequestOpts{
		KeyPath: keyPath, FIPSNpub: npub, Home: home, ValidatorName: name,
		RespondsTo: respondsTo, Relay: "ws://relay.example", NodeURL: "http://node", At: at,
	}, &bytes.Buffer{}, recorder.publish, view); err != nil {
		return nil, err
	}
	for _, ev := range recorder.snapshot() {
		if ev.Kind == KindPairRequest {
			return ParsePairRequest(&ev)
		}
	}
	return nil, fmt.Errorf("no request published")
}

func fipsHexOf(t *testing.T, npub string) string {
	t.Helper()
	h, err := fipsKeyHexFromNpub(npub)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
