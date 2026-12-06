package main

// Item 2 binary-level acceptance: the fact's tx reaches the chain over the
// LOOPBACK RPC.
//
// This is the one test that proves the route end to end, which no unit test can:
// a real `arena` binary starts a real two-validator CometBFT chain, a signed
// membership fact is broadcast to the validators' RPC endpoints exactly as the
// production fan-out does (relaysubmit.go RPCSubmitter -> broadcast_tx_sync),
// and the assertion is on the chain's own published state (the mesh /state
// endpoint) and on the application's real refusal log.
//
// It also proves the anchor seam is WIRED and replay-safe in the real binary: a
// fact anchored to a committed block is refused unless blockHashLookup is
// installed before node.NewNode (factcheck.go's default refuses with
// ErrAnchorLookupUnavailable), so a green run here is the seam's evidence.
//
// The anchor it uses is the PARENT block (spec §7.5): the fact is anchored to
// the block immediately preceding the one that must carry it, and the approval
// round is run BEFORE the anchor is chosen -- the same approvals are re-anchored
// and re-submitted if a heartbeat block makes the first anchor stale. Both are
// properties of the settled design, and neither can be shown by a unit test.
//
// Skips unless ARENA_FROST is set (the ceremony cannot run without it), like
// Item 1's binary test.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func TestItem2BinaryFactCommitsOverLoopbackRPC(t *testing.T) {
	frost := os.Getenv("ARENA_FROST")
	if frost == "" {
		t.Skip("ARENA_FROST is not set, so no real chain can be started")
	}
	// The chain's ports are fixed per validator index (node.go p2pPort/rpcPort/
	// httpPort), so this test cannot share a host with a running chain.
	for _, port := range []int{26656, 26657, 26666, 26667, 7101, 7102} {
		if portInUse(port) {
			t.Skipf("port %d is already in use: a chain is running on this host", port)
		}
	}

	mint := startItem2FakeMint(t)
	bin := buildItem2Arena(t)

	// Ceremony A: the chain's own key (2-of-2). Ceremony B: an unrelated FROST
	// group for the cohort the fact adds. Ceremony C: another, for the refused
	// fact (so the ONLY defect in that fact is its approval set) -- sized like
	// the cohort it describes, because the package must carry one verifying
	// share per member (FIX 4).
	root := t.TempDir()
	runItem2Arena(t, bin, frost, "init", "-root", root, "-mint", mint, "-validators", "2", "-threshold", "2")
	cerB := t.TempDir()
	runItem2Arena(t, bin, frost, "init", "-root", cerB, "-mint", mint, "-validators", "3", "-threshold", "2")
	cerC := t.TempDir()
	runItem2Arena(t, bin, frost, "init", "-root", cerC, "-mint", mint, "-validators", "3", "-threshold", "2")

	// A LEGACY chain: `arena init` writes an explicit cohort-1, so stripping it
	// is what proves the fact MATERIALISES the pre-change set before repointing
	// (Item 1 rule 3) rather than relying on the genesis entry being there.
	for _, home := range []string{"v1", "v2"} {
		stripGenesisCohorts(t, filepath.Join(root, home, "config", "genesis.json"))
	}
	chain := readItem2GenesisParams(t, filepath.Join(root, "v1", "config", "genesis.json"))
	added := readItem2GenesisParams(t, filepath.Join(cerB, "v1", "config", "genesis.json"))
	third := readItem2GenesisParams(t, filepath.Join(cerC, "v1", "config", "genesis.json"))
	if len(chain.Validators) != 2 || chain.Threshold != 2 {
		t.Fatalf("the chain's genesis roster is wrong: %d validators, threshold %d", len(chain.Validators), chain.Threshold)
	}

	rpc1, rpc2 := "http://127.0.0.1:26657", "http://127.0.0.1:26667"
	startItem2Node(t, bin, frost, root, 0)
	startItem2Node(t, bin, frost, root, 1)
	waitItem2(t, "the chain to commit its first block", 150*time.Second, func() bool {
		h, _, err := item2Status(rpc1)
		return err == nil && h >= 1
	})

	keys := map[string]*btcec.PrivateKey{}
	for _, home := range []string{"v1", "v2"} {
		sk, pub := readItem2VerdictKey(t, filepath.Join(root, home, "config", "verdict_key.json"))
		keys[pub] = sk
		if !chain.IsValidator(pub) {
			t.Fatalf("%s is not in the committed roster", pub)
		}
	}
	signer := keys[chain.Validators[0].Pubkey]
	if signer == nil {
		t.Fatal("no private key for the first roster member")
	}
	joinerSk, joiner := newNostrKey(t)
	// STAGE F: the joiner must arrive with its ed25519 consensus key, because
	// on this chain the roster binds one for every member and a member without
	// one would sign but never produce a block. The two existing members keep
	// the keys `arena init` wrote into their roster entries.
	joinerConsensus := stageFConsensusKey(t)
	request := strings.Repeat("5a", 32)

	// The fact: a second cohort of three members (both current validators plus
	// the joiner), threshold 2, the second ceremony's key and package, and one
	// approval from EVERY member of the pre-change roster. The signature is over
	// the fact's ADMISSION DIGEST (FIX 1) -- so the approvals are made after the
	// content is final, exactly as an off-chain approval round must be.
	approve := func(content MembershipFactContent, members ...ValidatorKey) []MembershipApproval {
		t.Helper()
		digest, err := content.admissionDigest()
		if err != nil {
			t.Fatal(err)
		}
		out := make([]MembershipApproval, 0, len(members))
		for _, m := range members {
			sk := keys[m.Pubkey]
			if m.Pubkey == joiner {
				sk = joinerSk
			}
			if sk == nil {
				t.Fatalf("no key held for %s", m.Pubkey)
			}
			sig, err := schnorr.Sign(sk, digest)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
		}
		return out
	}
	members := []ValidatorKey{
		chain.Validators[0],
		chain.Validators[1],
		{Pubkey: joiner, Name: "v3", Index: 3, ConsensusPubkey: joinerConsensus},
	}

	// THE APPROVAL ROUND RUNS BEFORE ANY ANCHOR IS CHOSEN (spec §7.5). The
	// payload is what the validators sign off-chain; the anchor is the
	// SUBMITTER's choice at submission time, because that round takes minutes or
	// days and no particular block survives it. So the digest must be the SAME
	// with and without an anchor -- asserted here, then relied on below.
	payload := MembershipFactContent{
		CohortID: "cohort-2", Members: members, Threshold: 2, Max: 3,
		GroupKey: added.GroupKey, FrostPublic: added.FrostPublic,
		RequestID: request,
	}
	payloadDigest, err := payload.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	anchored := payload
	anchored.Height, anchored.BlockHash = 1, strings.Repeat("ab", 32)
	anchoredDigest, err := anchored.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(anchoredDigest, payloadDigest) {
		t.Fatal("the anchor is covered by the admission digest: an off-chain approval round could not survive to the block it must land in")
	}
	approvals := approve(payload, chain.Validators...)

	// FAN OUT, exactly as the production submitter does: a tx must be in the
	// proposer's OWN mempool to be proposed promptly (node.go:58-62).
	submitter := RPCSubmitter{URLs: []string{rpc1, rpc2}, Timeout: 20 * time.Second}
	mesh := "http://127.0.0.1:7101/state"

	// THE ANCHOR IS THE PARENT OF THE BLOCK THAT CARRIES THE FACT, so the anchor
	// is read from the node's own RPC immediately before the submission: the
	// fact has to land in the very next produced block. If a heartbeat block
	// slips in between the two, the fact is refused at DELIVERY and the SAME
	// approval round is re-anchored and re-submitted -- which is precisely the
	// operator's retry (spec §7.5: the fact must land in the next produced
	// block, ~a minute after a deliberate action), and only possible because the
	// anchor is not signed.
	var (
		usedH    int64
		usedHash string
		got      Params
	)
	committed := false
	for attempt := 1; attempt <= 6 && !committed; attempt++ {
		h, hash, err := item2Status(rpc1)
		if err != nil {
			t.Fatalf("status: %v", err)
		}
		if h < 1 || len(hash) != 64 {
			t.Fatalf("the chain has no committed block to anchor to: height %d hash %q", h, hash)
		}
		usedH, usedHash = h, hash
		fact := payload
		fact.Height, fact.BlockHash, fact.Approvals = h, hash, approvals
		ev, err := BuildMembershipFactEvent(signer, fact, time.Now().Unix())
		if err != nil {
			t.Fatalf("build the fact: %v", err)
		}
		t.Logf("attempt %d: anchoring the fact to block %d (%s), its parent-to-be", attempt, h, hash)
		if _, err := submitter.SubmitEvent(context.Background(), *ev); err != nil {
			t.Fatalf("the chain refused the membership fact over the loopback RPC: %v", err)
		}
		// The chain's own published state is the assertion: the legacy set
		// materialised, the new cohort appended, the top level repointed.
		committed = waitItem2OK(20*time.Second, func() bool {
			p, err := item2MeshParams(mesh)
			if err != nil || len(p.Cohorts) != 2 {
				return false
			}
			got = p
			return true
		})
		if !committed {
			t.Logf("attempt %d: nothing committed after block %d; re-anchoring the SAME approvals to the new tip and resubmitting", attempt, h)
		}
	}
	if !committed {
		t.Fatal("the fact never committed: no attempt landed in the block immediately after its anchor")
	}
	if groupKeyX(got.Cohorts[0].GroupKey) != groupKeyX(chain.GroupKey) {
		t.Fatalf("the materialised entry does not carry the pre-change key: %+v", got.Cohorts[0])
	}
	// CreatedH is the fact's anchor height, which the parent rule forces to be
	// the block IMMEDIATELY BEFORE the one that carried the fact -- so a
	// committed fact at this height is itself the proof of the parent rule.
	if got.Cohorts[0].ID != legacyCohortID || got.Cohorts[0].CreatedH != usedH {
		t.Fatalf("the materialised legacy entry is wrong: %+v", got.Cohorts[0])
	}
	if got.Cohorts[1].ID != "cohort-2" || got.Cohorts[1].Max != 3 || got.Cohorts[1].Threshold != 2 {
		t.Fatalf("the appended cohort is wrong: %+v", got.Cohorts[1])
	}
	if groupKeyX(got.GroupKey) != groupKeyX(added.GroupKey) {
		t.Fatalf("the top-level key was not repointed: %s", got.GroupKey)
	}
	if len(got.Validators) != 3 || got.Validators[2].Pubkey != joiner {
		t.Fatalf("the top-level roster was not repointed: %+v", got.Validators)
	}
	t.Logf("committed: cohort-1 materialised at its parent height %d, cohort-2 appended, top level repointed to %s", usedH, groupKeyX(got.GroupKey))

	// A REFUSED fact: same shape, another key, but only two of the three
	// pre-change roster members approved it. The refusal is the app's own,
	// returned over the same loopback RPC, and the state must not move.
	//
	// BOTH validators must have APPLIED the fact first. broadcast_tx_sync runs
	// CheckTx on every endpoint, and a node whose app still holds the OLD roster
	// would judge this fact by the old set -- two approvals from two members,
	// which is complete there. So wait for both published states to carry the
	// new cohort before asserting the refusal; otherwise the test races the
	// second validator's app, not the code under test.
	mesh2 := "http://127.0.0.1:7102/state"
	waitItem2(t, "both validators to publish the new cohort", 60*time.Second, func() bool {
		p1, err1 := item2MeshParams(mesh)
		p2, err2 := item2MeshParams(mesh2)
		return err1 == nil && err2 == nil && len(p1.Cohorts) == 2 && len(p2.Cohorts) == 2
	})

	refused := MembershipFactContent{
		CohortID: "cohort-3", Members: members, Threshold: 2, Max: 3,
		GroupKey: third.GroupKey, FrostPublic: third.FrostPublic,
		RequestID: strings.Repeat("5b", 32),
		Height:    usedH, BlockHash: usedHash,
	}
	// Two of the three members of the roster now in force sign the admission
	// itself, so the ONLY defect in this fact is the missing third approval. Its
	// anchor is deliberately stale (the tip has moved on): the admission gate is
	// anchor-free by design (spec §7.5), so the refusal below is the approval set
	// and nothing else.
	refused.Approvals = approve(refused, members[0], members[1])
	ev2, err := BuildMembershipFactEvent(signer, refused, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	_, err = submitter.SubmitEvent(context.Background(), *ev2)
	if err == nil {
		t.Fatal("an incomplete approval set must be refused by the chain")
	}
	if !strings.Contains(err.Error(), ErrMembershipApprovalIncomplete.Error()) {
		t.Fatalf("the chain's refusal = %q, want it to name %s", err, ErrMembershipApprovalIncomplete)
	}
	t.Logf("refused over the loopback RPC with the app's own reason: %v", err)

	after, err := item2MeshParams(mesh)
	if err != nil {
		t.Fatalf("state after the refusal: %v", err)
	}
	if len(after.Cohorts) != 2 || groupKeyX(after.GroupKey) != groupKeyX(added.GroupKey) {
		t.Fatalf("a refused fact moved the chain's state: %+v", after.Cohorts)
	}
	if after.Threshold != got.Threshold {
		t.Fatalf("a refused fact moved Params: threshold %d -> %d", got.Threshold, after.Threshold)
	}
}

// ---------------------------------------------------------------------------
// helpers

func portInUse(port int) bool {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// startItem2FakeMint is a NUT-10/NUT-11 mint, which is what `arena init` and
// `arena node` both require before they will pin or serve a chain.
func startItem2FakeMint(t *testing.T) string {
	t.Helper()
	hx := strings.Repeat("ab", 32)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"nuts":{"10":{},"11":{}}}`)
	})
	mux.HandleFunc("/v1/keysets", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"keysets":[{"id":"00fake","unit":"sat","active":true}]}`)
	})
	mux.HandleFunc("/v1/keys/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"keysets":[{"id":"00fake","keys":{"1":"02`+hx+`"},"input_fee_ppk":0}]}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func buildItem2Arena(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "arena-item2")
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", bin, ".")
	build.Env = os.Environ()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func runItem2Arena(t *testing.T, bin, frost string, args ...string) string {
	t.Helper()
	run := exec.Command(bin, args...)
	run.Env = append(os.Environ(), "ARENA_FROST="+frost)
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("arena %s exited non-zero: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// stripGenesisCohorts removes the explicit cohort-1 entry `arena init` writes,
// so the chain starts in the LEGACY state (Params.Cohorts == nil).
func stripGenesisCohorts(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read genesis: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("genesis is not an object: %v", err)
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(doc["app_state"], &state); err != nil {
		t.Fatalf("app_state is not an object: %v", err)
	}
	if _, ok := state["cohorts"]; !ok {
		t.Fatal("`arena init` did not write a cohorts entry: nothing to strip")
	}
	delete(state, "cohorts")
	appState, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	doc["app_state"] = appState
	doc2, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, doc2, 0o600); err != nil {
		t.Fatalf("write genesis: %v", err)
	}
	var p Params
	if err := json.Unmarshal(appState, &p); err != nil {
		t.Fatalf("stripped app_state is not a Params: %v", err)
	}
	if p.Cohorts != nil {
		t.Fatal("the stripped genesis still carries cohorts")
	}
}

func readItem2GenesisParams(t *testing.T, path string) Params {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read genesis: %v", err)
	}
	var doc struct {
		AppState json.RawMessage `json:"app_state"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("genesis is not valid JSON: %v", err)
	}
	var p Params
	if err := json.Unmarshal(doc.AppState, &p); err != nil {
		t.Fatalf("app_state is not a Params: %v", err)
	}
	return p
}

func readItem2VerdictKey(t *testing.T, path string) (*btcec.PrivateKey, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read verdict key: %v", err)
	}
	var doc struct {
		Pubkey string `json:"pubkey"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("verdict key is not valid JSON: %v", err)
	}
	b, err := hex.DecodeString(doc.Secret)
	if err != nil || len(b) != 32 {
		t.Fatalf("verdict key secret is not 32 bytes of hex: %v", err)
	}
	sk, _ := btcec.PrivKeyFromBytes(b)
	return sk, doc.Pubkey
}

// startItem2Node runs one validator for real and captures its stdout, so a
// failure can show the node's own log.
func startItem2Node(t *testing.T, bin, frost, root string, i int) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), fmt.Sprintf("node-v%d.log", i+1))
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "node", "-root", root, "-i", strconv.Itoa(i+1))
	cmd.Env = append(os.Environ(), "ARENA_FROST="+frost)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		t.Fatalf("start node %d: %v", i+1, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		f.Close()
		if t.Failed() {
			if b, err := os.ReadFile(logPath); err == nil {
				lines := strings.Split(strings.TrimSpace(string(b)), "\n")
				if len(lines) > 40 {
					lines = lines[len(lines)-40:]
				}
				t.Logf("node v%d log (tail):\n%s", i+1, strings.Join(lines, "\n"))
			}
		}
	})
}

func waitItem2(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	if !waitItem2OK(timeout, ok) {
		t.Fatalf("timed out after %s waiting for %s", timeout, what)
	}
}

// waitItem2OK polls until ok returns true or the timeout passes, and REPORTS
// the outcome instead of failing: the self-healing loop above needs to tell
// "not committed yet" from "an error".
func waitItem2OK(timeout time.Duration, ok func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok() {
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return ok()
}

func item2Get(url string, out any) error {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<22))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s: %s", url, resp.Status, body)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

// item2Status returns the newest committed height and its block hash, LOWER
// cased exactly as the anchor seam lower-cases it.
func item2Status(rpc string) (int64, string, error) {
	var out struct {
		Result struct {
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
				LatestBlockHash   string `json:"latest_block_hash"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := item2Get(rpc+"/status", &out); err != nil {
		return 0, "", err
	}
	h, err := strconv.ParseInt(out.Result.SyncInfo.LatestBlockHeight, 10, 64)
	if err != nil {
		return 0, "", err
	}
	return h, strings.ToLower(out.Result.SyncInfo.LatestBlockHash), nil
}

// item2MeshParams reads the chain's own published state from the node's mesh
// listener: that is the committed Params, not a promise.
func item2MeshParams(mesh string) (Params, error) {
	var out struct {
		Params Params `json:"params"`
	}
	if err := item2Get(mesh, &out); err != nil {
		return Params{}, err
	}
	return out.Params, nil
}
