package main

// Tests for the DKG DELIVERY SERVICE (dkgservice.go).
//
// The property under test is the one that has never been exercised: a ceremony
// completing across TWO SEPARATE SERVICES over HTTP, where each side holds only
// its own secrets and the result is proved by receipts rather than by a
// coordinator's declaration.
//
// These tests stand two httptest servers up and drive the real routes with real
// signed envelopes and the real arena-frost binary. Nothing is faked except the
// transport's address, because the question is precisely whether two endpoints
// that never share memory can agree.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// dkgTestPeer is one side of a two-service ceremony.
type dkgTestPeer struct {
	id     int
	sk     *btcec.PrivateKey
	svc    *dkgService
	server *httptest.Server
}

// newTestPeers stands up one service per declared member, each with its own
// signing key and its own HTTP listener.
func newTestPeers(t *testing.T, spec dkgSpec, call func(string, any, any) error) ([]*dkgTestPeer, Params) {
	t.Helper()
	peers := make([]*dkgTestPeer, 0, spec.Max)
	params := Params{}
	for _, id := range spec.Members {
		sk := dkgTestKey(t)
		svc, err := newDKGService(spec, id, sk, call)
		if err != nil {
			t.Fatalf("service for %d: %v", id, err)
		}
		p := &dkgTestPeer{id: id, sk: sk, svc: svc}
		mux := http.NewServeMux()
		// The params closure is fixed per service: the roster the envelope is
		// checked against.
		local := params
		dkgServe(mux, svc, func() Params { return local })
		p.server = httptest.NewServer(mux)
		t.Cleanup(p.server.Close)
		peers = append(peers, p)
		params.Validators = append(params.Validators, ValidatorKey{
			Pubkey: NostrPubkeyHex(sk), Name: fmt.Sprintf("v%d", id), Index: id,
		})
	}
	// Every service must validate against the SAME roster, so rebuild the
	// closures with the complete set. (A real deployment reads one committed
	// Params; the test has to assemble it the same way for both sides.)
	for _, p := range peers {
		mux := http.NewServeMux()
		roster := params
		dkgServe(mux, p.svc, func() Params { return roster })
		p.server.Close()
		p.server = httptest.NewServer(mux)
		t.Cleanup(p.server.Close)
	}
	return peers, params
}

// callPeer issues one signed request to a peer's service.
func callPeer(t *testing.T, p *dkgTestPeer, route string, from int, fromSK *btcec.PrivateKey, body any) (int, map[string]any) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	env, err := signMeshEnvelope(fromSK, route, from, "", b, time.Now())
	if err != nil {
		t.Fatalf("envelope: %v", err)
	}
	eb, _ := json.Marshal(env)
	req, err := http.NewRequest(http.MethodPost, p.server.URL+route, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Arena-Envelope", string(eb))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

// THE CORE CASE: two services, over HTTP, complete a 2-of-2 and both derive the
// SAME group key, each proved by its own signed receipt.
//
// This is the pairing the two boxes will run. If it passes here, the transport
// is sound and the remaining risk is configuration, not code.
func TestTwoServicesCompleteAPairOverHTTP(t *testing.T) {
	call := realFrostCall(t)
	if testing.Short() {
		t.Skip("skipping two-service ceremony in -short")
	}
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	peers, _ := newTestPeers(t, spec, call)
	a, b := peers[0], peers[1]

	// Round 1 on both, then each side learns the other's announcement.
	_, sa := callPeer(t, a, "/dkg/round1", b.id, b.sk, struct{}{})
	_, sb := callPeer(t, b, "/dkg/round1", a.id, a.sk, struct{}{})
	annA := annFrom(t, sa)
	annB := annFrom(t, sb)
	if annA.SpecHash != annB.SpecHash {
		t.Fatalf("the pair is running different declarations: %s vs %s", shortHash(annA.SpecHash), shortHash(annB.SpecHash))
	}

	if code, out := callPeer(t, a, "/dkg/round1/accept", b.id, b.sk, map[string]any{"from": b.id, "ann": annB}); code != 200 {
		t.Fatalf("a must accept b's announcement: %d %v", code, out)
	}
	if code, out := callPeer(t, b, "/dkg/round1/accept", a.id, a.sk, map[string]any{"from": a.id, "ann": annA}); code != 200 {
		t.Fatalf("b must accept a's announcement: %d %v", code, out)
	}

	// Round 2 on both.
	code, ra := callPeer(t, a, "/dkg/round2", b.id, b.sk, struct{}{})
	if code != 200 {
		t.Fatalf("a round2: %d %v", code, ra)
	}
	code, rb := callPeer(t, b, "/dkg/round2", a.id, a.sk, struct{}{})
	if code != 200 {
		t.Fatalf("b round2: %d %v", code, rb)
	}
	r2A := round2For(t, ra, b.id) // a's packages ADDRESSED TO b
	r2B := round2For(t, rb, a.id)

	// Round 3: each side gets the packages addressed to it — i.e. the PEER's
	// package, keyed by the peer. (Putting one's own id here is the mistake the
	// service correctly refuses: "inbox contains a package from itself".)
	code, fa := callPeer(t, a, "/dkg/final", b.id, b.sk, map[string]any{"inbox": map[int]json.RawMessage{b.id: r2B}, "cohort": "pair-1"})
	if code != 200 {
		t.Fatalf("a final: %d %v", code, fa)
	}
	code, fb := callPeer(t, b, "/dkg/final", a.id, a.sk, map[string]any{"inbox": map[int]json.RawMessage{a.id: r2A}, "cohort": "pair-1"})
	if code != 200 {
		t.Fatalf("b final: %d %v", code, fb)
	}

	// NO SECRET LEAVES THE SERVICE, and this is the only place that can assert it:
	// the call above drives /dkg/final AS A PEER, which is exactly the position an
	// attacker who wants the other share would occupy. The response once carried
	// the participant's full key package, which holds `signing_share` — so a caller
	// could fetch the peer's private share, and a holder of both shares signs
	// ALONE, meaning the 2-of-2 would not be one. Asserting it here is what makes
	// the disclosure visible to the suite instead of only to a reader.
	for name, out := range map[string]map[string]any{"a": fa, "b": fb} {
		if _, ok := out["key_package"]; ok {
			t.Errorf("the /dkg/final response to %s carries key_package, which is this participant's SECRET share", name)
		}
		blob, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(blob), "signing_share") {
			t.Errorf("the /dkg/final response to %s carries signing_share: %s", name, blob)
		}
		// The refusal must not have removed what a caller legitimately needs.
		if out["group_key"] == nil || out["receipt"] == nil {
			t.Errorf("the response to %s is missing the public terms a caller needs: %v", name, out)
		}
	}

	// THE ACCEPTANCE TEST: the two receipts must agree on one key.
	ga, _ := fa["group_key"].(string)
	gb, _ := fb["group_key"].(string)
	if ga == "" || gb == "" {
		t.Fatalf("a side produced no group key: a=%q b=%q", ga, gb)
	}
	if ga != gb {
		t.Fatalf("THE PAIR DID NOT FORM: different group keys %s vs %s", shortHash(ga), shortHash(gb))
	}

	// And the tally, from receipts alone, confirms it.
	var receipts []dkgReceipt
	for _, out := range []map[string]any{fa, fb} {
		raw, err := json.Marshal(out["receipt"])
		if err != nil {
			t.Fatalf("receipt: %v", err)
		}
		r, err := decodeReceipt(raw)
		if err != nil {
			t.Fatalf("decode receipt: %v", err)
		}
		receipts = append(receipts, r)
	}
	res, err := tallyDKGReceipts(receipts, dkgTally{RequireAll: true})
	if err != nil {
		t.Fatalf("the tally must accept an honest pair: %v", err)
	}
	if res.GroupKey != ga {
		t.Fatalf("the tally's key must be the one both derived: %s vs %s", shortHash(res.GroupKey), shortHash(ga))
	}
}

func annFrom(t *testing.T, out map[string]any) dkgAnnounce {
	t.Helper()
	pkg, ok := out["package"]
	if !ok {
		t.Fatalf("no package in %v", out)
	}
	raw, _ := json.Marshal(pkg)
	sh, _ := out["spec_hash"].(string)
	return dkgAnnounce{SpecHash: sh, Package: json.RawMessage(raw)}
}

func round2For(t *testing.T, out map[string]any, recipient int) json.RawMessage {
	t.Helper()
	m, ok := out["round2"].(map[string]any)
	if !ok {
		t.Fatalf("no round2 in %v", out)
	}
	v, ok := m[fmt.Sprint(recipient)]
	if !ok {
		t.Fatalf("no round-2 package addressed to %d: %v", recipient, m)
	}
	raw, _ := json.Marshal(v)
	return json.RawMessage(raw)
}

// A request WITHOUT a signed envelope is refused before any ceremony state is
// touched. This is the ordering rule: an unauthenticated caller must never be
// able to make the service consume a round.
func TestAnUnsignedRequestIsRefusedBeforeAnyRound(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	peers, _ := newTestPeers(t, spec, call)
	a := peers[0]

	req, _ := http.NewRequest(http.MethodPost, a.server.URL+"/dkg/round1", strings.NewReader("{}"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("an unsigned request must be 401, got %d", resp.StatusCode)
	}
	// And the ceremony state is untouched: this participant has no secret yet.
	if a.svc.part.secret1 != nil {
		t.Fatal("an unauthenticated request must not run a round")
	}
}

// A peer cannot announce on another participant's behalf: the envelope proves
// who called, so a body claiming a different identity is refused.
func TestAPeerCannotAnnounceForAnotherParticipant(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}
	peers, _ := newTestPeers(t, spec, call)
	a, b := peers[0], peers[1]

	_, sb := callPeer(t, b, "/dkg/round1", a.id, a.sk, struct{}{})
	annB := annFrom(t, sb)
	// b signs the envelope but the body claims to be participant 3.
	code, out := callPeer(t, a, "/dkg/round1/accept", b.id, b.sk, map[string]any{"from": 3, "ann": annB})
	if code != 401 {
		t.Fatalf("a peer speaking for another participant must be 401, got %d %v", code, out)
	}
}

// A participant that announces twice with DIFFERENT packages is equivocating and
// must be refused at the moment it happens, not silently overwritten.
func TestAnEquivocatingAnnouncementIsRefused(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	peers, _ := newTestPeers(t, spec, call)
	a, b := peers[0], peers[1]

	_, sb := callPeer(t, b, "/dkg/round1", a.id, a.sk, struct{}{})
	annB := annFrom(t, sb)
	if code, out := callPeer(t, a, "/dkg/round1/accept", b.id, b.sk, map[string]any{"from": b.id, "ann": annB}); code != 200 {
		t.Fatalf("first announcement must be accepted: %d %v", code, out)
	}
	// Now a DIFFERENT package from the same peer.
	forged := dkgAnnounce{SpecHash: annB.SpecHash, Package: json.RawMessage(`"DIFFERENT"`)}
	code, out := callPeer(t, a, "/dkg/round1/accept", b.id, b.sk, map[string]any{"from": b.id, "ann": forged})
	if code != 409 {
		t.Fatalf("an equivocating second announcement must be refused, got %d %v", code, out)
	}
	if !strings.Contains(fmt.Sprint(out["error"]), "different packages") {
		t.Fatalf("the refusal must name equivocation: %v", out)
	}
}

// Round 2 is refused until every declared peer has announced, naming who is
// missing rather than producing packages for a partial set.
func TestRound2WaitsForEveryDeclaredPeer(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 3, Min: 2, Members: []int{1, 2, 3}}
	peers, _ := newTestPeers(t, spec, call)
	a, b := peers[0], peers[1]

	if code, out := callPeer(t, a, "/dkg/round1", b.id, b.sk, struct{}{}); code != 200 {
		t.Fatalf("round1: %d %v", code, out)
	}
	// Only b has announced; participant 3 has not.
	_, sb := callPeer(t, b, "/dkg/round1", a.id, a.sk, struct{}{})
	if code, out := callPeer(t, a, "/dkg/round1/accept", b.id, b.sk, map[string]any{"from": b.id, "ann": annFrom(t, sb)}); code != 200 {
		t.Fatalf("accept: %d %v", code, out)
	}
	code, out := callPeer(t, a, "/dkg/round2", b.id, b.sk, struct{}{})
	if code != 409 {
		t.Fatalf("round 2 must wait for participant 3, got %d %v", code, out)
	}
	if !strings.Contains(fmt.Sprint(out["error"]), "waiting") {
		t.Fatalf("the refusal must name who is missing: %v", out)
	}
}

// ⚠️ THE SUBSET ATTACK, ACROSS THE WIRE. A declared member of a 4-member
// ceremony is approached by a coordinator running a 3-member ceremony. Before
// the spec binding this would have completed; now the declaration hash on the
// announcement is refused by name.
func TestASubsetCeremonyIsRefusedOverTheWire(t *testing.T) {
	call := realFrostCall(t)
	declared := dkgSpec{Max: 4, Min: 3, Members: []int{1, 2, 3, 4}}
	subset := dkgSpec{Max: 3, Min: 3, Members: []int{1, 2, 3}}

	peers, _ := newTestPeers(t, declared, call)
	a := peers[0]

	// A sub-set announcement for "participant 2" produced under a DIFFERENT
	// declaration (here, a genuine 3-of-3 for the subset's spec).
	sub, err := newDKGParticipant(subset, 2)
	if err != nil {
		t.Fatalf("subset participant: %v", err)
	}
	subAnn, err := sub.Round1(call)
	if err != nil {
		t.Fatalf("subset round1: %v", err)
	}
	if subAnn.SpecHash == declared.Hash() {
		t.Fatal("test setup: the subset announcement must hash differently")
	}
	// Participant 2 (a real declared member) signs the envelope honestly.
	code, out := callPeer(t, a, "/dkg/round1/accept", 2, peers[1].sk, map[string]any{"from": 2, "ann": subAnn})
	if code != 409 {
		t.Fatalf("a sub-set announcement must be refused, got %d %v", code, out)
	}
	if !strings.Contains(fmt.Sprint(out["error"]), "declaration") && !strings.Contains(fmt.Sprint(out["error"]), "sets differ") {
		t.Fatalf("the refusal must name the declaration mismatch: %v", out)
	}
}

// The receipt pins the signer's identity: an attestation is only accepted under
// the key that made it.
func TestAReceiptIsBoundToItsSigner(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	peers, _ := newTestPeers(t, spec, call)
	a := peers[0]

	// Run a and b through a real pair so a holds a group key to attest.
	b := peers[1]
	_, sa := callPeer(t, a, "/dkg/round1", b.id, b.sk, struct{}{})
	_, sb := callPeer(t, b, "/dkg/round1", a.id, a.sk, struct{}{})
	callPeer(t, a, "/dkg/round1/accept", b.id, b.sk, map[string]any{"from": b.id, "ann": annFrom(t, sb)})
	callPeer(t, b, "/dkg/round1/accept", a.id, a.sk, map[string]any{"from": a.id, "ann": annFrom(t, sa)})
	if code, out := callPeer(t, a, "/dkg/round2", b.id, b.sk, struct{}{}); code != 200 {
		t.Fatalf("a round2 must run before its final: %d %v", code, out)
	}
	_, rb := callPeer(t, b, "/dkg/round2", a.id, a.sk, struct{}{})
	code, fa := callPeer(t, a, "/dkg/final", b.id, b.sk, map[string]any{"inbox": map[int]json.RawMessage{b.id: round2For(t, rb, a.id)}, "cohort": "pair-1"})
	if code != 200 {
		t.Fatalf("final: %d %v", code, fa)
	}
	raw, _ := json.Marshal(fa["receipt"])
	r, err := decodeReceipt(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	// The receipt names a's pubkey and verifies against it.
	if _, err := schnorr.ParsePubKey(mustHexT(t, r.Pubkey)); err != nil {
		t.Fatalf("receipt pubkey is not a point: %v", err)
	}
	if err := verifyDKGReceipt(r); err != nil {
		t.Fatalf("the receipt must verify: %v", err)
	}
	// Re-pointing it at another participant breaks verification.
	r.Participant = b.id
	if _, err := tallyDKGReceipts([]dkgReceipt{r}, dkgTally{Min: 1}); err == nil {
		t.Fatal("a receipt re-pointed at another participant must not verify")
	}
}

func mustHexT(t *testing.T, s string) []byte {
	t.Helper()
	var out []byte
	for i := 0; i+1 < len(s); i += 2 {
		var v int
		if _, err := fmt.Sscanf(s[i:i+2], "%02x", &v); err != nil {
			t.Fatalf("hex: %v", err)
		}
		out = append(out, byte(v))
	}
	return out
}

// A ceremony that exceeds its TTL is refused rather than silently proceeding on
// half-kept state.
func TestAnExpiredCeremonyIsRefused(t *testing.T) {
	call := realFrostCall(t)
	spec := dkgSpec{Max: 2, Min: 2, Members: []int{1, 2}}
	sk := dkgTestKey(t)
	svc, err := newDKGService(spec, 1, sk, call)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	if _, err := svc.Round1(); err != nil {
		t.Fatalf("round1: %v", err)
	}
	// Jump the clock past the TTL.
	later := time.Now().Add(dkgRoundTTL + time.Minute)
	svc.now = func() time.Time { return later }
	if _, err := svc.Round2(); err == nil {
		t.Fatal("an expired ceremony must be refused")
	}
	_ = os.Getenv("ARENA_FROST")
}
