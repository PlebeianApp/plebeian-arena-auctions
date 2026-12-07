package main

// STAGE E tests: the joint genesis must name a chain a node can actually START,
// and the pairing flow must place each side's OWN FROST share and the peer's
// CometBFT node id where the node reads them.
//
// Written BEFORE pairboot.go / pairdkg.go and the Stage E command paths exist,
// so the first run fails to COMPILE. That is stated plainly in the report and is
// not behavioural evidence; the behavioural run is the one after implementation.
//
// WHAT THESE TESTS EXIST TO CATCH:
//  1. a joint genesis with an EMPTY app_state. A node fatals on it twice
//     (requireMintCapabilities on the empty mint URL, loadShareForCohort with no
//     share), so the genesis the pairing flow forms must commit the mint, the
//     keyset, the FROST group key and the two-member cohort.
//  2. the CometBFT node id missing from the wire. peers.txt is `id@host:port`
//     and cannot be written without the peer's id, so the node forms a
//     single-node network and never produces a block.
//  3. a FROST share that one side can read from the other's disk. Each side must
//     end with its OWN share under cohorts/<cohort>/frost_key.json, produced by
//     a cooperative ceremony -- never copied.
//  4. a private key on the wire: the node key's private scalar is grepped out of
//     every published event, in the base64 form the key file itself uses.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/cometbft/cometbft/p2p"
)

// pairNodeIDOf reads (or creates) the node key the way `arena node` will and
// returns the ID that key publishes. The pairing command must produce the SAME
// id, because peers.txt is written before the node starts.
func pairNodeIDOf(t *testing.T, home string) string {
	t.Helper()
	nk, err := p2p.LoadOrGenNodeKey(filepath.Join(home, "config", "node_key.json"))
	if err != nil {
		t.Fatalf("load node key in %s: %v", home, err)
	}
	return string(nk.ID())
}

// testMintKeyset is a fixed, structurally sound keyset so these tests need no
// network. The mint itself is exercised by the acceptance run, not here.
func testMintKeyset() mintKeyset {
	return mintKeyset{
		ID: strings.Repeat("ab", 32),
		Keys: map[string]string{
			"1":  "02" + strings.Repeat("11", 32),
			"2":  "03" + strings.Repeat("22", 32),
			"4":  "02" + strings.Repeat("33", 32),
			"16": "03" + strings.Repeat("44", 32),
		},
		InputFeePpk: 100,
	}
}

func fixedMintRead(ks mintKeyset) func(context.Context, string) (mintKeyset, error) {
	return func(context.Context, string) (mintKeyset, error) { return ks, nil }
}

const testGroupKey = "03" + "5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f"

// ---------------------------------------------------------------------------
// 1. The node key is generated locally and only its ID is published.

func TestPairAnnounceGeneratesItsOwnNodeKeyAndPublishesOnlyTheID(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}

	err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
		P2PAddr: "127.0.0.2:26656", DKGAddr: "127.0.0.2:7201",
	}, io.Discard, relay.publish, nil)
	if err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	ev := relay.snapshot()[0]
	ann, err := ParsePairAnnounce(&ev)
	if err != nil {
		t.Fatalf("the announce this CLI built does not parse: %v", err)
	}
	if want := pairNodeIDOf(t, h.aHome); ann.NodeID != want {
		t.Fatalf("announce node_id = %q, want the home's node key id %q", ann.NodeID, want)
	}
	if ann.P2PAddr != "127.0.0.2:26656" {
		t.Fatalf("announce p2p_addr = %q, want 127.0.0.2:26656", ann.P2PAddr)
	}
	if ann.DKGAddr != "127.0.0.2:7201" {
		t.Fatalf("announce dkg_addr = %q, want 127.0.0.2:7201", ann.DKGAddr)
	}
	// The home also holds the verdict identity the node derives its participant
	// index from, so it must be the key that signed the announce.
	vk, err := loadVerdictKey(filepath.Join(h.aHome, "config", "verdict_key.json"))
	if err != nil {
		t.Fatalf("the pairing flow did not leave the home's verdict key: %v", err)
	}
	if NostrPubkeyHex(vk) != ann.RosterPubkey {
		t.Fatalf("home verdict key %s != announce signer %s", NostrPubkeyHex(vk), ann.RosterPubkey)
	}

	// 🔐 NO PRIVATE KEY ON THE WIRE. The node key file holds a base64 ed25519
	// scalar; neither it nor the file's field name may appear in the event.
	raw, err := os.ReadFile(filepath.Join(h.aHome, "config", "node_key.json"))
	if err != nil {
		t.Fatalf("read node key: %v", err)
	}
	var nk struct {
		PrivKey struct {
			Value string `json:"value"`
		} `json:"priv_key"`
	}
	if err := json.Unmarshal(raw, &nk); err != nil {
		t.Fatalf("decode node key: %v", err)
	}
	if nk.PrivKey.Value == "" {
		t.Fatal("node key file carries no priv_key.value; the leak probe would be vacuous")
	}
	if strings.Contains(ev.Content, nk.PrivKey.Value) {
		t.Fatal("the node key's PRIVATE half is in the published announce")
	}
	if strings.Contains(ev.Content, "priv_key") {
		t.Fatal("the published announce carries a priv_key field")
	}
}

// ---------------------------------------------------------------------------
// 2. The new wire fields are validated by name, not silently carried.

func TestPairWireRefusesAMalformedNodeIDByName(t *testing.T) {
	h := newPairHomes(t)
	ev := signedPairEvent(t, h.aSk, KindPairAnnounce, PairAnnounceContent{
		Schema: PairAnnounceSchema, RosterPubkey: NostrPubkeyHex(h.aSk), FIPSPubkey: fipsHexOf(t, h.aNpub),
		ConsensusPubkey: strings.Repeat("3c", 32), ValidatorName: "validator-a", At: tNow,
		NodeID: "zz" + strings.Repeat("ab", 19), P2PAddr: "127.0.0.2:26656",
	}, tNow)
	if _, err := ParsePairAnnounce(ev); !errors.Is(err, ErrPairBadNodeID) || !strings.Contains(err.Error(), "pair_bad_node_id") {
		t.Fatalf("malformed node_id: err = %v, want pair_bad_node_id", err)
	}
}

func TestPairWireRefusesAMalformedP2PAddrByName(t *testing.T) {
	h := newPairHomes(t)
	ev := signedPairEvent(t, h.bSk, KindPairRequest, PairRequestContent{
		Schema: PairRequestSchema, RespondsTo: strings.Repeat("ab", 32), RosterPubkey: NostrPubkeyHex(h.bSk),
		FIPSPubkey: fipsHexOf(t, h.bNpub), ConsensusPubkey: strings.Repeat("3c", 32),
		ValidatorName: "validator-b", At: tNow,
		NodeID: strings.Repeat("ab", 20), P2PAddr: "127.0.0.3",
	}, tNow)
	if _, err := ParsePairRequest(ev); !errors.Is(err, ErrPairBadP2PAddr) || !strings.Contains(err.Error(), "pair_bad_p2p_addr") {
		t.Fatalf("portless p2p_addr: err = %v, want pair_bad_p2p_addr", err)
	}
}

// ---------------------------------------------------------------------------
// 3. A bootable genesis: real app_state, and peers.txt on BOTH sides.

func TestPairAcceptRefusesABootGenesisWithoutThePeerNodeID(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
		P2PAddr: "127.0.0.2:26656",
	}, io.Discard, relay.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, _ := ParsePairAnnounce(&relay.snapshot()[0])
	// The requester publishes NO node id / p2p address: a genesis formed from it
	// could not name the second machine in peers.txt.
	reqEvent, err := BuildPairRequestEvent(h.bSk, announce.ID, h.bNpub, strings.Repeat("3c", 32), "validator-b", tNow+1)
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
		Mint: "http://mint.test", MintRead: fixedMintRead(testMintKeyset()),
		GroupKey: testGroupKey, FrostPublic: pkpFor(t, testGroupKey, 2),
		P2PAddr: "127.0.0.2:26656",
	}, io.Discard, relay.publish, fetch)
	if !errors.Is(err, ErrPairBootFieldsMissing) || !strings.Contains(err.Error(), "pair_boot_fields_missing") {
		t.Fatalf("accept without the peer's node id: err = %v, want pair_boot_fields_missing", err)
	}
	if n := len(relay.snapshot()); n != 1 { // the announce only: the request was never published
		t.Fatalf("a refused accept published an event (%d events)", n)
	}
}

func TestPairAcceptFormsABootableAppStateAndBothSidesWritePeers(t *testing.T) {
	h := newPairHomes(t)
	relay := &pairRecorder{}
	var out bytes.Buffer
	fetch := func(_ context.Context, _ string) ([]PendingPair, error) {
		return PendingPairs(relay.snapshot()), nil
	}
	// A announces: its own consensus key, node id, p2p address.
	if err := runPairAnnounce(pairAnnounceOpts{
		KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
		ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
		P2PAddr: "127.0.0.2:26656",
	}, &out, relay.publish, nil); err != nil {
		t.Fatalf("pair-announce: %v", err)
	}
	announce, err := ParsePairAnnounce(&relay.snapshot()[0])
	if err != nil {
		t.Fatal(err)
	}
	// B asks to pair, naming its own node id and p2p address, then waits.
	done := make(chan error, 1)
	go func() {
		done <- runPairRequest(pairRequestOpts{
			KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome, ValidatorName: "validator-b",
			RespondsTo: announce.ID, Relay: "ws://relay.example", NodeURL: "http://node",
			At: tNow + 1, Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 5 * time.Second,
			P2PAddr: "127.0.0.3:26666",
			// The accept carries the digest only (a real app state is larger than
			// the inline cap), so the joiner fetches the bytes from the node.
			GenesisFetch: func(context.Context, string) ([]byte, error) {
				return os.ReadFile(pairHomeGenesisPath(h.aHome))
			},
		}, &out, relay.publish, fetch)
	}()
	reqEvent := waitForKind(t, relay, KindPairRequest)
	request, err := ParsePairRequest(&reqEvent)
	if err != nil {
		t.Fatal(err)
	}
	// A accepts: the genesis commits the mint, the keyset, the FROST key and the
	// two-member cohort -- not `{}`.
	if err := runPairAccept(pairAcceptOpts{
		KeyPath: h.aKeyPath, RequestID: request.ID, Home: h.aHome,
		FormGenesis: true, NodeURL: "http://node", Relay: "ws://relay.example", At: tNow + 2,
		Mint: "http://mint.test", MintRead: fixedMintRead(testMintKeyset()),
		GroupKey: testGroupKey, FrostPublic: pkpFor(t, testGroupKey, 2),
		P2PAddr: "127.0.0.2:26656",
	}, &out, relay.publish, fetch); err != nil {
		t.Fatalf("pair-accept: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("joiner waiting for the accept: %v", err)
	}

	aRaw, err := os.ReadFile(pairHomeGenesisPath(h.aHome))
	if err != nil {
		t.Fatalf("A's genesis: %v", err)
	}
	bRaw, err := os.ReadFile(pairHomeGenesisPath(h.bHome))
	if err != nil {
		t.Fatalf("B's genesis: %v", err)
	}
	if !bytes.Equal(aRaw, bRaw) {
		t.Fatal("the two homes do not hold the same genesis bytes")
	}
	var g struct {
		AppState Params `json:"app_state"`
	}
	if err := json.Unmarshal(aRaw, &g); err != nil {
		t.Fatalf("genesis app_state: %v", err)
	}
	p := g.AppState
	if p.MintURL != "http://mint.test" || p.KeysetID != testMintKeyset().ID {
		t.Fatalf("app_state mint = %q keyset = %q, want http://mint.test / %s", p.MintURL, p.KeysetID, testMintKeyset().ID)
	}
	if len(p.Keys) == 0 {
		t.Fatal("app_state carries no mint keys: a node cannot value a proof")
	}
	if p.GroupKey != testGroupKey || len(p.FrostPublic) == 0 {
		t.Fatalf("app_state FROST group = %q (public package %d bytes)", p.GroupKey, len(p.FrostPublic))
	}
	if p.Threshold != 2 || len(p.Validators) != 2 {
		t.Fatalf("app_state threshold = %d over %d validators, want 2-of-2", p.Threshold, len(p.Validators))
	}
	// The roster is the two ROSTER identities, in flow order: the announcer is
	// participant 1, the requester 2. The index the node derives must match the
	// DKG's participant id, or loadShareForCohort finds the wrong share.
	if p.Validators[0].Pubkey != announce.RosterPubkey || p.Validators[0].Index != 1 {
		t.Fatalf("roster[0] = %+v, want the announcer at index 1", p.Validators[0])
	}
	if p.Validators[1].Pubkey != request.RosterPubkey || p.Validators[1].Index != 2 {
		t.Fatalf("roster[1] = %+v, want the requester at index 2", p.Validators[1])
	}
	// The FIPS npub is the ONLY value the admission path admits a member by
	// (fipsadmission.go, committedFIPSMembership), so each committed member must
	// carry its OWN: the announcer's on its entry, the requester's on its own.
	// An empty or swapped identity is a chain whose mesh ports can never be
	// promoted -- the pair would form a genesis it can never connect.
	if p.Validators[0].FIPSNpub != h.aNpub {
		t.Fatalf("roster[0].FIPSNpub = %q, want the announcer's own %q", p.Validators[0].FIPSNpub, h.aNpub)
	}
	if p.Validators[1].FIPSNpub != h.bNpub {
		t.Fatalf("roster[1].FIPSNpub = %q, want the requester's own %q", p.Validators[1].FIPSNpub, h.bNpub)
	}
	if len(p.Cohorts) != 1 {
		t.Fatalf("app_state carries %d cohorts, want the one the chain is born on", len(p.Cohorts))
	}
	c := p.Cohorts[0]
	if c.ID != legacyCohortID || c.GroupKey != testGroupKey || c.Threshold != 2 || c.Max != 2 || len(c.Members) != 2 {
		t.Fatalf("cohort = %+v, want %s 2-of-2 on the committed group key", c, legacyCohortID)
	}
	// The cohort is the same roster, so its members must carry the same OWN
	// identities: a member named by a superseded cohort is withdrawn by the npub
	// the cohort commits, so an empty one there is unwithdrawable.
	if c.Members[0].FIPSNpub != h.aNpub || c.Members[1].FIPSNpub != h.bNpub {
		t.Fatalf("cohort members carry npubs %q/%q, want %q/%q",
			c.Members[0].FIPSNpub, c.Members[1].FIPSNpub, h.aNpub, h.bNpub)
	}

	// peers.txt must name the OTHER machine, id@host:port, in the one format the
	// node reads.
	aNode, bNode := pairNodeIDOf(t, h.aHome), pairNodeIDOf(t, h.bHome)
	aPeers, err := os.ReadFile(filepath.Join(h.aHome, "peers.txt"))
	if err != nil {
		t.Fatalf("A's peers.txt: %v", err)
	}
	if want := bNode + "@127.0.0.3:26666"; string(aPeers) != want {
		t.Fatalf("A's peers.txt = %q, want %q", aPeers, want)
	}
	if _, err := parsePersistentPeersText(string(aPeers)); err != nil {
		t.Fatalf("A's peers.txt is not CometBFT's format: %v", err)
	}
	bPeers, err := os.ReadFile(filepath.Join(h.bHome, "peers.txt"))
	if err != nil {
		t.Fatalf("B's peers.txt: %v", err)
	}
	if want := aNode + "@127.0.0.2:26656"; string(bPeers) != want {
		t.Fatalf("B's peers.txt = %q, want %q", bPeers, want)
	}
	if _, err := parsePersistentPeersText(string(bPeers)); err != nil {
		t.Fatalf("B's peers.txt is not CometBFT's format: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 4. The committed roster carries each member's OWN FIPS npub, and a party
//    without one is refused by name before anything is committed.

// A party that carries no FIPS npub -- or a malformed one -- must be refused BY
// NAME: ValidatorKey.FIPSNpub is the ONLY value the FIPS admission path admits a
// member by, so a genesis that committed an empty identity would look fine and
// never open a single port. This is the same guard every other party field gets.
func TestBuildPairParamsRefusesAPartyWithoutAFIPSNpub(t *testing.T) {
	base := func(aNpub, bNpub string) pairParamsIn {
		return pairParamsIn{
			MintURL: "http://mint.test", Keyset: testMintKeyset(),
			GroupKey: testGroupKey, FrostPublic: pkpFor(t, testGroupKey, 2),
			Parties: []PairParty{
				{ConsensusPubkey: strings.Repeat("11", 32), RosterPubkey: strings.Repeat("a1", 32), Name: "validator-a", FIPSNpub: aNpub},
				{ConsensusPubkey: strings.Repeat("22", 32), RosterPubkey: strings.Repeat("b2", 32), Name: "validator-b", FIPSNpub: bNpub},
			},
			Threshold: 2,
		}
	}
	// The happy shape: both identities present and distinct.
	if _, err := buildPairParams(base(testNpub(t), testNpub(t))); err != nil {
		t.Fatalf("two usable npubs were refused: %v", err)
	}
	// Missing on either side: refused by name, never committed.
	for name, in := range map[string]pairParamsIn{
		"announcer": base("", testNpub(t)),
		"requester": base(testNpub(t), ""),
	} {
		if _, err := buildPairParams(in); !errors.Is(err, ErrPairParamsMissing) || !strings.Contains(err.Error(), "pair_params_missing") {
			t.Fatalf("%s with no fips npub: err = %v, want pair_params_missing", name, err)
		}
	}
	// Malformed: refused by name.
	if _, err := buildPairParams(base("npub1notarealidentity", testNpub(t))); !errors.Is(err, ErrPairParamsMissing) || !strings.Contains(err.Error(), "pair_params_missing") {
		t.Fatalf("a malformed fips npub: err = %v, want pair_params_missing", err)
	}
	// The same identity on both members is the same defect: one of them can
	// never be admitted, and the membership fact refuses a npub named twice.
	dup := testNpub(t)
	if _, err := buildPairParams(base(dup, dup)); !errors.Is(err, ErrPairParamsMissing) || !strings.Contains(err.Error(), "pair_params_missing") {
		t.Fatalf("the same fips npub named twice: err = %v, want pair_params_missing", err)
	}
}

// ---------------------------------------------------------------------------
// 5. The joiner re-derives the genesis from its own share, and refuses a
//    disagreement with the digest the signed accept named.

// writePairShareFile writes the PUBLIC part of a cohort key record into a home.
// It stands in for the cooperative ceremony's output; the derivation reads only
// group_key and public_key_package, which both sides hold after the ceremony.
func writePairShareFile(t *testing.T, home, cohort, groupKey string, pkp json.RawMessage) {
	t.Helper()
	path := filepath.Join(home, "config", "cohorts", cohort, "frost_key.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"cohort": cohort, "group_key": groupKey,
		"key_package": json.RawMessage(`{}`), "public_key_package": pkp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPairJoinerDerivesTheBootableGenesisAndRefusesADisagreement(t *testing.T) {
	run := func(t *testing.T, bKeyset mintKeyset) (aRaw, bRaw []byte, err error) {
		h := newPairHomes(t)
		// ONE public package, as the ceremony produces: both sides hold the same
		// public_key_package, so a re-derivation must reproduce the same bytes.
		pkp := pkpFor(t, testGroupKey, 2)
		writePairShareFile(t, h.bHome, legacyCohortID, testGroupKey, pkp)
		relay := &pairRecorder{}
		fetch := func(_ context.Context, _ string) ([]PendingPair, error) {
			return PendingPairs(relay.snapshot()), nil
		}
		if err := runPairAnnounce(pairAnnounceOpts{
			KeyPath: h.aKeyPath, FIPSNpub: h.aNpub, Home: h.aHome,
			ValidatorName: "validator-a", Relay: "ws://relay.example", At: tNow,
			P2PAddr: "127.0.0.2:26656",
		}, io.Discard, relay.publish, fetch); err != nil {
			t.Fatalf("pair-announce: %v", err)
		}
		announce, err := ParsePairAnnounce(&relay.snapshot()[0])
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- runPairRequest(pairRequestOpts{
				KeyPath: h.bKeyPath, FIPSNpub: h.bNpub, Home: h.bHome, ValidatorName: "validator-b",
				RespondsTo: announce.ID, Relay: "ws://relay.example", NodeURL: "http://node",
				At: tNow + 1, Wait: true, WaitInterval: time.Millisecond, WaitTimeout: 5 * time.Second,
				P2PAddr: "127.0.0.3:26666",
				Mint:    "http://mint.test", MintRead: fixedMintRead(bKeyset),
			}, io.Discard, relay.publish, fetch)
		}()
		reqEvent := waitForKind(t, relay, KindPairRequest)
		request, err := ParsePairRequest(&reqEvent)
		if err != nil {
			t.Fatal(err)
		}
		acceptErr := runPairAccept(pairAcceptOpts{
			KeyPath: h.aKeyPath, RequestID: request.ID, Home: h.aHome,
			FormGenesis: true, NodeURL: "http://node", Relay: "ws://relay.example", At: tNow + 2,
			Mint: "http://mint.test", MintRead: fixedMintRead(testMintKeyset()),
			GroupKey: testGroupKey, FrostPublic: pkp,
			P2PAddr: "127.0.0.2:26656",
		}, io.Discard, relay.publish, fetch)
		if acceptErr != nil {
			t.Fatalf("pair-accept: %v", acceptErr)
		}
		reqErr := <-done
		aRaw, _ = os.ReadFile(pairHomeGenesisPath(h.aHome))
		bRaw, _ = os.ReadFile(pairHomeGenesisPath(h.bHome))
		return aRaw, bRaw, reqErr
	}

	// The same inputs derive the same bytes.
	aRaw, bRaw, err := run(t, testMintKeyset())
	if err != nil {
		t.Fatalf("joiner deriving the genesis: %v", err)
	}
	if !bytes.Equal(aRaw, bRaw) {
		t.Fatal("the two homes do not hold the same genesis bytes: the joiner's derivation disagrees")
	}

	// A different keyset is a different chain. The digest the signed accept named
	// is the authority, so the joiner refuses by name.
	other := testMintKeyset()
	other.Keys = map[string]string{"1": "02" + strings.Repeat("99", 32)}
	_, _, err = run(t, other)
	if !errors.Is(err, ErrPairGenesisHashMismatch) || !strings.Contains(err.Error(), "pair_genesis_hash_mismatch") {
		t.Fatalf("joiner with a different keyset: err = %v, want pair_genesis_hash_mismatch", err)
	}
}

func TestPairDKGTwoSidesAgreeOnOneKeyAndWriteTheirOwnShares(t *testing.T) {
	if os.Getenv("ARENA_FROST") == "" {
		t.Skip("ARENA_FROST is not set, so no real FROST ceremony can run")
	}
	h := newPairHomes(t)
	aSk, aPub := newNostrKey(t)
	bSk, bPub := newNostrKey(t)

	// Two listeners up front, so the peers can be named before the ceremony
	// starts (the commands bind a fixed address; a test may bind :0).
	la, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lb, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		id  int
		out dkgRunResult
		err error
	}
	ch := make(chan res, 2)
	run := func(home string, id int, sk *btcec.PrivateKey, ln net.Listener, peerID int, peerNpub, peerAddr string) {
		out, err := runDKGSide(dkgRun{
			Spec: dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}, ID: id, Cohort: legacyCohortID,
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
	if ra.err != nil {
		t.Fatalf("participant 1: %v", ra.err)
	}
	if rb.err != nil {
		t.Fatalf("participant 2: %v", rb.err)
	}
	if ra.out.Final.GroupKey == "" || ra.out.Final.GroupKey != rb.out.Final.GroupKey {
		t.Fatalf("the two sides derived different group keys: %q vs %q", ra.out.Final.GroupKey, rb.out.Final.GroupKey)
	}
	if ra.out.Verdict.SpecHash != rb.out.Verdict.SpecHash {
		t.Fatalf("the two sides ran different declarations: %s vs %s", shortHash(ra.out.Verdict.SpecHash), shortHash(rb.out.Verdict.SpecHash))
	}
	aShare, err := os.ReadFile(ra.out.SharePath)
	if err != nil {
		t.Fatalf("A's share: %v", err)
	}
	bShare, err := os.ReadFile(rb.out.SharePath)
	if err != nil {
		t.Fatalf("B's share: %v", err)
	}
	if bytes.Equal(aShare, bShare) {
		t.Fatal("both sides hold the SAME bytes: one side copied the other's key package")
	}
	// The PUBLIC key package must be BYTE-IDENTICAL on both sides: it is what a
	// signing round aggregates under, and the joiner re-derives the joint genesis
	// from its own copy -- a whitespace difference would fail the digest check.
	var af, bf struct {
		GroupKey  string          `json:"group_key"`
		PublicPkg json.RawMessage `json:"public_key_package"`
	}
	if err := json.Unmarshal(aShare, &af); err != nil {
		t.Fatalf("A's share: %v", err)
	}
	if err := json.Unmarshal(bShare, &bf); err != nil {
		t.Fatalf("B's share: %v", err)
	}
	if !bytes.Equal(af.PublicPkg, bf.PublicPkg) {
		t.Fatalf("the two sides hold different PUBLIC packages:\nA: %s\nB: %s", af.PublicPkg, bf.PublicPkg)
	}
	roster := []ValidatorKey{{Pubkey: aPub, Name: "validator-a", Index: 1}, {Pubkey: bPub, Name: "validator-b", Index: 2}}
	for _, c := range []struct {
		home string
		pub  string
	}{{h.aHome, aPub}, {h.bHome, bPub}} {
		fk, _, err := loadShareForGroup(c.home, ra.out.Final.GroupKey, roster, c.pub, 0)
		if err != nil {
			t.Fatalf("loadShareForGroup(%s): %v", c.home, err)
		}
		if groupKeyX(fk.GroupKey) != groupKeyX(ra.out.Final.GroupKey) {
			t.Fatalf("%s holds a share for group %s, chain is on %s", c.home, fk.GroupKey, ra.out.Final.GroupKey)
		}
	}
	// The share path is the one the node's loader scans.
	want := filepath.Join(h.aHome, "config", "cohorts", legacyCohortID, "frost_key.json")
	if ra.out.SharePath != want {
		t.Fatalf("A's share path = %s, want %s", ra.out.SharePath, want)
	}
	// 🔐 and neither share file's secret may be on the other side's disk: the
	// key_package is this participant's alone.
	if strings.Contains(string(bShare), string(aShare)) && len(aShare) > 0 {
		t.Fatal("A's key package appears inside B's share file")
	}
}
