package main

// The operator surface for the pairing flow: `arena pair-announce`,
// `arena pair-request`, `arena pair-accept`.  Written before the commands
// exist, so the first run fails to COMPILE; the behavioural run is the one
// after implementation, and it is what the report cites.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/privval"
)

// pairRecorder captures what a command published, without a relay socket.
type pairRecorder struct {
	mu     sync.Mutex
	events []Event
	relays []string
	err    error
}

func (r *pairRecorder) publish(_ context.Context, relayURL string, ev *Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.events = append(r.events, *ev)
	r.relays = append(r.relays, relayURL)
	return nil
}

func (r *pairRecorder) only(t *testing.T) Event {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) != 1 {
		t.Fatalf("published %d events, want exactly 1", len(r.events))
	}
	return r.events[0]
}

func TestPairAnnounceCommandPublishesASignedAnnounce(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)

	recorder := &pairRecorder{}
	var out bytes.Buffer
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: keyPath, FIPSNpub: f.npub, ConsensusPubkey: f.consensus,
		ValidatorName: f.name, Relay: "ws://relay.example", At: tNow,
	}, &out, recorder.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	ev := recorder.only(t)
	if ev.Kind != KindPairAnnounce {
		t.Fatalf("published kind %d, want %d", ev.Kind, KindPairAnnounce)
	}
	announce, err := ParsePairAnnounce(&ev)
	if err != nil {
		t.Fatalf("the command published an announce that does not parse: %v", err)
	}
	if announce.RosterPubkey != f.roster || announce.Signer != f.roster {
		t.Fatalf("announce roster=%q signer=%q, want %q: the command must sign under the named key", announce.RosterPubkey, announce.Signer, f.roster)
	}
	if !strings.Contains(out.String(), announce.ID) {
		t.Fatalf("the command did not print the announce id %s: %s", announce.ID, out.String())
	}
}

func TestPairRequestCommandReadsTheAnnounceAndPublishes(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)
	announce, _ := f.announce(t, tNow)

	fetch := func(_ context.Context, nodeURL string) ([]PendingPair, error) {
		return PendingPairsStored([]StoredPair{{Event: announce.Event, Announce: announce}}), nil
	}
	recorder := &pairRecorder{}
	var out bytes.Buffer
	if err := runPairRequest(pairRequestOpts{
		KeyPath: keyPath, FIPSNpub: f.npub, ConsensusPubkey: f.consensus,
		ValidatorName: "validator-b", Relay: "ws://relay.example", At: tNow + 1,
		// No -respond-to: the command picks the ONE pending announce.
		NodeURL: "http://127.0.0.1:7101",
	}, &out, recorder.publish, fetch); err != nil {
		t.Fatalf("pair-request: %v", err)
	}
	ev := recorder.only(t)
	if ev.Kind != KindPairRequest {
		t.Fatalf("published kind %d, want %d", ev.Kind, KindPairRequest)
	}
	request, err := ParsePairRequest(&ev)
	if err != nil {
		t.Fatalf("the command published a request that does not parse: %v", err)
	}
	if request.RespondsTo != announce.ID {
		t.Fatalf("request responds_to = %q, want the announce %q", request.RespondsTo, announce.ID)
	}
	if request.RosterPubkey != f.roster {
		t.Fatalf("request roster = %q, want the signer %q", request.RosterPubkey, f.roster)
	}
	if !strings.Contains(out.String(), announce.ID) {
		t.Fatalf("the command did not print the announce it answered: %s", out.String())
	}
}

func TestPairRequestCommandRefusesAnUnknownAnnounce(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)
	fetch := func(_ context.Context, _ string) ([]PendingPair, error) { return nil, nil }

	err := runPairRequest(pairRequestOpts{
		KeyPath: keyPath, FIPSNpub: f.npub, ConsensusPubkey: f.consensus,
		ValidatorName: "validator-b", Relay: "ws://relay.example", At: tNow + 1,
		RespondsTo: strings.Repeat("ab", 32), NodeURL: "http://127.0.0.1:7101",
	}, &bytes.Buffer{}, (&pairRecorder{}).publish, fetch)
	if !errors.Is(err, ErrPairAnnounceNotFound) || !strings.Contains(err.Error(), "pair_announce_not_found") {
		t.Fatalf("pair-request with an unknown -respond-to: err = %v, want pair_announce_not_found", err)
	}
}

func TestPairAcceptCommandPublishesTheGenesisDigest(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)

	genesis := []byte(`{"chain_id":"pair-test","validators":["a","b"]}`)
	genesisPath := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(genesisPath, genesis, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(genesis)
	want := hex.EncodeToString(sum[:])

	recorder := &pairRecorder{}
	var out bytes.Buffer
	if err := runPairAccept(pairAcceptOpts{
		KeyPath: keyPath, RequestID: request.ID, GenesisPath: genesisPath,
		Relay: "ws://relay.example", At: tNow + 2,
	}, &out, recorder.publish, nil); err != nil {
		t.Fatalf("pair-accept: %v", err)
	}
	ev := recorder.only(t)
	if ev.Kind != KindPairAccept {
		t.Fatalf("published kind %d, want %d", ev.Kind, KindPairAccept)
	}
	accept, err := ParsePairAccept(&ev)
	if err != nil {
		t.Fatalf("the command published an accept that does not parse: %v", err)
	}
	if accept.RequestID != request.ID || accept.GenesisSHA256 != want {
		t.Fatalf("accept request=%q genesis=%q, want %q/%q", accept.RequestID, accept.GenesisSHA256, request.ID, want)
	}
	if accept.RosterPubkey != f.roster {
		t.Fatalf("accept roster = %q, want the signer %q", accept.RosterPubkey, f.roster)
	}
	if !strings.Contains(out.String(), want) {
		t.Fatalf("the command did not print the genesis digest %s: %s", want, out.String())
	}
}

// A hand-declared digest that disagrees with the genesis file is the exact
// "genesis_sha256 says one thing, the file says another" hole Stage B's
// verification depends on. It is refused BEFORE an accept is published.
func TestPairAcceptCommandRefusesADigestThatDisagreesWithTheFile(t *testing.T) {
	f := newPairFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, f.sk)
	request, _ := f.request(t, strings.Repeat("ab", 32), tNow)

	genesisPath := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(genesisPath, []byte(`{"chain_id":"pair-test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	recorder := &pairRecorder{}
	err := runPairAccept(pairAcceptOpts{
		KeyPath: keyPath, RequestID: request.ID, GenesisPath: genesisPath,
		GenesisSHA256: strings.Repeat("00", 32), Relay: "ws://relay.example", At: tNow + 2,
	}, &bytes.Buffer{}, recorder.publish, nil)
	if !errors.Is(err, ErrPairGenesisHashMismatch) || !strings.Contains(err.Error(), "pair_genesis_hash_mismatch") {
		t.Fatalf("pair-accept with a disagreeing digest: err = %v, want pair_genesis_hash_mismatch", err)
	}
	if n := len(recorder.events); n != 0 {
		t.Fatalf("a refused accept published %d events, want 0", n)
	}
}

// The consensus key file a validator already has is a CometBFT
// priv_validator_key.json. The command must read its PUBLIC half and nothing
// else: this test generates a REAL file with the same library the node uses,
// so the base64 shape is not an assumption.
func TestPairConsensusKeyFileReadsOnlyThePublicHalf(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "priv_validator_key.json")
	pv, err := privval.GenFilePV(keyPath, filepath.Join(dir, "priv_validator_state.json"),
		func() (crypto.PrivKey, error) { return ed25519.GenPrivKey(), nil })
	if err != nil {
		t.Fatalf("generate a CometBFT private validator key: %v", err)
	}
	pv.Save()

	got, err := resolveConsensusPubkey("", keyPath)
	if err != nil {
		t.Fatalf("read the consensus public key: %v", err)
	}
	want := hex.EncodeToString(pv.Key.PubKey.Bytes())
	if got != want {
		t.Fatalf("consensus pubkey = %q, want the file's PUBLIC key %q", got, want)
	}
	// The private scalar is never returned, so it cannot reach content.
	if strings.Contains(strings.ToLower(got), hex.EncodeToString(pv.Key.PrivKey.Bytes())) {
		t.Fatal("resolveConsensusPubkey returned the private key")
	}
}

// The /pairs surface mirrors /joins, including its gate: the pairing view names
// FIPS keys and consensus keys, and Stage B will act on them.
func TestPairsSurfaceIsGatedToMeshPeers(t *testing.T) {
	f := newPairFixture(t)
	announce, ev := f.announce(t, tNow)
	observer, err := NewObserver(ObserverConfig{URL: "ws://pairs.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	observer.HandleForTest(context.Background(), nostrEvent(t, &ev))
	view := &relayObserverView{}
	view.set([]*Observer{observer})

	handler := pairsHandler(view, []string{"10.0.0.1:7101"})
	// No relay configured means no observers at all: the view must answer an
	// empty list rather than panic (mirrors the join view's guard).
	empty := &relayObserverView{}
	if rows := empty.pendingPairs(); len(rows) != 0 {
		t.Fatalf("an unset view listed %d pending pairs", len(rows))
	}
	emptyHandler := pairsHandler(empty, nil)
	emptyReq := httptest.NewRequest(http.MethodGet, "/pairs", nil)
	emptyReq.RemoteAddr = "127.0.0.1:55555"
	emptyRec := httptest.NewRecorder()
	emptyHandler(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusOK || strings.TrimSpace(emptyRec.Body.String()) != "[]" {
		t.Fatalf("an unset view answered %d %q, want 200 []", emptyRec.Code, emptyRec.Body.String())
	}
	cases := []struct {
		name   string
		remote string
		want   int
	}{
		{"a configured mesh peer", "10.0.0.1:55555", http.StatusOK},
		{"the node itself on loopback", "127.0.0.1:55555", http.StatusOK},
		{"a stranger", "203.0.113.7:55555", http.StatusForbidden},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/pairs", nil)
		req.RemoteAddr = tc.remote
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s (%s): status = %d, want %d; body %s", tc.name, tc.remote, rec.Code, tc.want, rec.Body.String())
		}
		if tc.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "pairs_not_a_peer") {
			t.Fatalf("%s: refused, but not by name: %s", tc.name, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/pairs", nil)
	req.RemoteAddr = "10.0.0.1:55555"
	rec := httptest.NewRecorder()
	handler(rec, req)
	var rows []PendingPair
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("the gated response is not the pending-pairs list: %v (%s)", err, rec.Body.String())
	}
	if len(rows) != 1 || rows[0].AnnounceID != announce.ID || rows[0].Signer != f.roster {
		t.Fatalf("the gated response does not carry the announce and its signer: %s", rec.Body.String())
	}
}
