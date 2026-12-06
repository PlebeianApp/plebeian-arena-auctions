package main

// STAGE F LIVE ACCEPTANCE — a RUNNING 2-validator chain integrates a THIRD
// validator, driven through the join objects, and the third produces blocks.
//
// It is GATED because it spawns three real `arena node` processes on the
// validator ports and takes ~1-2 minutes:
//
//	STAGE_F_LIVE=1 ARENA_FROST=... go test -count=1 -run TestStageFLiveThreeValidatorChain -v
//
// Without the gate it SKIPS (and the report says so), so the ordinary suite is
// not made slow or port-bound by an acceptance harness.
//
// WHAT IT ASSERTS, in the order the stage's acceptance lists them:
//  1. before: the RPC validator set has TWO members and both nodes produce
//     blocks with matching app hashes;
//  2. a membership fact built from the join objects (members = the two current
//     validators + the joiner, carrying the joiner's ed25519 consensus key) is
//     submitted through the validators' loopback RPC and commits;
//  3. after: the RPC validator set has THREE members, the joiner's consensus key
//     at power 10 -- CometBFT changed its set, which only an
//     abci.ValidatorUpdate from FinalizeBlock can do;
//  4. all three heights advance TOGETHER and the app hash at a common height is
//     identical on all three -- the joiner replayed the chain from genesis and
//     derived the same state, including the fact;
//  5. the new cohort's FROST key produces a real threshold signature that
//     verifies under the group key the chain COMMITTED;
//  6. additivity: block 1's app hash is unchanged after the addition, the old
//     cohort is still in committed Params with its own key, and the old shares
//     still produce a valid signature.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto"
	cmted25519 "github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
)

const (
	stageFRPC1  = "http://127.0.0.1:26657"
	stageFRPC2  = "http://127.0.0.1:26667"
	stageFRPC3  = "http://127.0.0.1:26677"
	stageFMesh3 = "http://127.0.0.1:7103"
)

func stageFAppHash(t *testing.T, rpc string, height int64) string {
	t.Helper()
	var out struct {
		Result struct {
			Block struct {
				Header struct {
					AppHash string `json:"app_hash"`
				} `json:"header"`
			} `json:"block"`
		} `json:"result"`
	}
	if err := item2Get(fmt.Sprintf("%s/block?height=%d", rpc, height), &out); err != nil {
		t.Fatalf("read block %d from %s: %v", height, rpc, err)
	}
	return strings.ToLower(out.Result.Block.Header.AppHash)
}

// stageFValidators reads the consensus set the node's CometBFT is actually on.
func stageFValidators(rpc string) (map[string]int64, error) {
	var out struct {
		Result struct {
			Validators []struct {
				Address string `json:"address"`
				PubKey  struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"pub_key"`
				VotingPower string `json:"voting_power"`
			} `json:"validators"`
		} `json:"result"`
	}
	if err := item2Get(rpc+"/validators", &out); err != nil {
		return nil, err
	}
	set := map[string]int64{}
	for _, v := range out.Result.Validators {
		raw, err := base64.StdEncoding.DecodeString(v.PubKey.Value)
		if err != nil {
			return nil, fmt.Errorf("validator %s pubkey: %w", v.Address, err)
		}
		power, err := strconv.ParseInt(v.VotingPower, 10, 64)
		if err != nil {
			return nil, err
		}
		set[hex.EncodeToString(raw)] = power
	}
	return set, nil
}

// stageFSubmitRaw puts arbitrary bytes in the mempool so a block is produced on
// demand: the chain commits on activity, and the acceptance must not wait a
// full one-minute heartbeat between assertions. (The bytes are rejected by
// decodeTx, which is still a committed block with a Code 2 result.)
func stageFSubmitRaw(t *testing.T, rpc string, tx []byte) {
	t.Helper()
	url := rpc + "/broadcast_tx_sync?tx=0x" + hex.EncodeToString(tx)
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Get(url)
	if err != nil {
		t.Logf("broadcast to %s: %v", rpc, err)
		return
	}
	resp.Body.Close()
}

// stageFWriteJoinerHome gives the joining validator what it needs to RUN before
// the fact commits: its own consensus key, node key and verdict identity, the
// chain's own genesis, and a peers.txt naming the two validators. It writes no
// share for cohort-1: that cohort's shares belong to its members.
func stageFWriteJoinerHome(t *testing.T, root string, idx int) (rosterPub, consensusPub string) {
	t.Helper()
	home := homeOf(root, idx)
	nc := nodeConfig(home, idx, "", fmt.Sprintf("127.0.0.1:%d", p2pPort(idx)), fmt.Sprintf("127.0.0.1:%d", rpcPort(idx)))
	cfg.EnsureRoot(home)
	if err := os.MkdirAll(filepath.Join(home, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	pv, err := privval.GenFilePV(nc.PrivValidatorKeyFile(), nc.PrivValidatorStateFile(),
		func() (crypto.PrivKey, error) { return cmted25519.GenPrivKey(), nil })
	if err != nil {
		t.Fatal(err)
	}
	pv.Save()
	pub, err := pv.GetPubKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p2p.LoadOrGenNodeKey(nc.NodeKeyFile()); err != nil {
		t.Fatal(err)
	}
	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	vk, _ := json.MarshalIndent(verdictKeyFile{Pubkey: NostrPubkeyHex(sk), Secret: hex.EncodeToString(sk.Serialize())}, "", " ")
	if err := os.WriteFile(filepath.Join(home, "config", "verdict_key.json"), vk, 0o600); err != nil {
		t.Fatal(err)
	}
	gen, err := os.ReadFile(filepath.Join(homeOf(root, 0), "config", "genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "genesis.json"), gen, 0o600); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 0; i < 2; i++ {
		nk, err := p2p.LoadOrGenNodeKey(filepath.Join(homeOf(root, i), "config", "node_key.json"))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, fmt.Sprintf("%s@127.0.0.1:%d", nk.ID(), p2pPort(i)))
	}
	if err := os.WriteFile(filepath.Join(home, "peers.txt"), []byte(strings.Join(ids, ",")), 0o600); err != nil {
		t.Fatal(err)
	}
	return NostrPubkeyHex(sk), hex.EncodeToString(pub.Bytes())
}

// stageFLegacyShares reads the 2-of-2 cohort's key packages `arena init` wrote,
// one per home. They are the OLD cohort's shares; the test signs with them after
// the repoint to prove additivity with real cryptography.
func stageFLegacyShares(t *testing.T, root string, n int) (shares []json.RawMessage, ids []int) {
	t.Helper()
	for i := 0; i < n; i++ {
		raw, err := os.ReadFile(filepath.Join(homeOf(root, i), "config", "frost_key.json"))
		if err != nil {
			t.Fatalf("read validator %d's legacy share: %v", i+1, err)
		}
		var fk frostKeyFile
		if err := json.Unmarshal(raw, &fk); err != nil {
			t.Fatalf("parse validator %d's legacy share: %v", i+1, err)
		}
		shares = append(shares, fk.KeyPackage)
		ids = append(ids, fk.Participant)
	}
	return shares, ids
}

func TestStageFLiveThreeValidatorChain(t *testing.T) {
	if os.Getenv("STAGE_F_LIVE") != "1" {
		t.Skip("set STAGE_F_LIVE=1 to run the three-process acceptance (spawns nodes on 26656/26666/26676)")
	}
	frost := os.Getenv("ARENA_FROST")
	if frost == "" {
		t.Skip("ARENA_FROST is not set")
	}
	bin := buildItem2Arena(t)
	mint := startItem2FakeMint(t)
	root := t.TempDir()
	runItem2Arena(t, bin, frost, "init", "-root", root, "-mint", mint, "-validators", "2", "-threshold", "2")

	before := readItem2GenesisParams(t, filepath.Join(root, "v1", "config", "genesis.json"))
	if len(before.Validators) != 2 || before.Validators[0].ConsensusPubkey == "" || before.Validators[1].ConsensusPubkey == "" {
		t.Fatalf("the genesis must bind both validators' consensus keys: %+v", before.Validators)
	}
	oldGroup, oldPKP := before.GroupKey, before.FrostPublic
	oldShares, oldShareIDs := stageFLegacyShares(t, root, 2)

	// The joining validator's home: its OWN keys, the chain's genesis, the two
	// validators' node ids. It has no share for cohort-1 -- and must not need one.
	joinerPub, joinerConsensus := stageFWriteJoinerHome(t, root, 2)

	// The new cohort's ceremony material: a real 3-of-2 DKG. Each participant's
	// share is written only into its own home, under the cohort id the fact
	// names (the layout `arena dkg` writes).
	newKeys, newPKP, newGroup, err := frostDKG(3, 2)
	if err != nil {
		t.Fatalf("the new cohort's DKG failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		dir := filepath.Join(homeOf(root, i), "config", "cohorts", "cohort-2")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		kb, _ := json.MarshalIndent(frostKeyFile{Participant: i + 1, KeyPackage: newKeys[i], GroupKey: newGroup}, "", " ")
		if err := os.WriteFile(filepath.Join(dir, "frost_key.json"), kb, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	startItem2Node(t, bin, frost, root, 0)
	startItem2Node(t, bin, frost, root, 1)
	startItem2Node(t, bin, frost, root, 2)

	waitItem2(t, "a 2-member validator set on validator 1", 90*time.Second, func() bool {
		set, err := stageFValidators(stageFRPC1)
		return err == nil && len(set) == 2
	})
	waitItem2(t, "both validators to produce blocks", 90*time.Second, func() bool {
		h1, _, e1 := item2Status(stageFRPC1)
		h2, _, e2 := item2Status(stageFRPC2)
		return e1 == nil && e2 == nil && h1 >= 1 && h2 >= 1
	})

	// (1) BEFORE: two producers, one state. A block's HEADER app_hash is the app
	// hash produced by the PREVIOUS block, so height 1's header is empty by
	// construction; the additivity baseline must come from a block at height 2+
	// (the header then carries a real hash). Record it on BOTH validators.
	preSet, err := stageFValidators(stageFRPC1)
	if err != nil {
		t.Fatal(err)
	}
	if len(preSet) != 2 {
		t.Fatalf("before the fact the validator set is %v, want 2", preSet)
	}
	waitItem2(t, "height 2 so a block header carries a real app hash", 60*time.Second, func() bool {
		h, _, err := item2Status(stageFRPC1)
		return err == nil && h >= 2
	})
	// The header of block H carries the app hash the chain produced after block
	// H-1, so block 2's header is the first that carries a real one. Record it
	// on BOTH validators; this exact height's hash must survive the addition
	// unchanged.
	histHeight, _, _ := item2Status(stageFRPC1)
	histHash := stageFAppHash(t, stageFRPC1, histHeight)
	if histHash == "" || len(histHash) != 64 {
		t.Fatalf("the historical app hash at height %d is %q, not a sha256", histHeight, histHash)
	}
	if other := stageFAppHash(t, stageFRPC2, histHeight); other != histHash {
		t.Fatalf("the two validators disagree on height %d's app hash: %s vs %s", histHeight, histHash, other)
	}

	// (2) the fact, built from the join objects the CLI drives.
	keys := map[string]*btcec.PrivateKey{}
	for i := 0; i < 2; i++ {
		sk, pub := readItem2VerdictKey(t, filepath.Join(homeOf(root, i), "config", "verdict_key.json"))
		keys[pub] = sk
	}
	joinerSk, err := loadJoinKey(filepath.Join(homeOf(root, 2), "config", "verdict_key.json"))
	if err != nil {
		t.Fatal(err)
	}
	keys[joinerPub] = joinerSk
	members := []ValidatorKey{
		before.Validators[0], before.Validators[1],
		{Pubkey: joinerPub, Name: "validator 3", Index: 3, ConsensusPubkey: joinerConsensus},
	}
	payload := MembershipFactContent{
		Schema: MembershipFactSchema, CohortID: "cohort-2", Members: members,
		Threshold: 2, Max: 3, GroupKey: newGroup, FrostPublic: newPKP,
		RequestID: strings.Repeat("5a", 32),
	}
	digest, err := payload.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	approvals := make([]MembershipApproval, 0, 2)
	for _, m := range before.Validators {
		sig, err := schnorr.Sign(keys[m.Pubkey], digest)
		if err != nil {
			t.Fatal(err)
		}
		approvals = append(approvals, MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
	}

	// SUBMIT against the parent block, retrying if the anchor goes stale while
	// the block is produced.
	submitted := false
	for attempt := 1; attempt <= 6 && !submitted; attempt++ {
		h, hash, err := readAnchorFromRPC(context.Background(), stageFRPC1)
		if err != nil {
			t.Fatalf("read anchor: %v", err)
		}
		c := payload
		c.Height, c.BlockHash, c.Approvals = h, hash, approvals
		ev, err := BuildMembershipFactEvent(keys[before.Validators[0].Pubkey], c, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		sub := RPCSubmitter{URLs: []string{stageFRPC1, stageFRPC2}, Timeout: 20 * time.Second}
		if res, err := sub.SubmitEvent(context.Background(), *ev); err == nil {
			t.Logf("attempt %d: fact submitted at anchor %d (%s), tx %s", attempt, h, hash, res.TxHash)
			submitted = true
			break
		} else {
			t.Logf("attempt %d: anchor %d was superseded: %v", attempt, h, err)
		}
		time.Sleep(1500 * time.Millisecond)
	}
	if !submitted {
		t.Fatal("the membership fact was never accepted by the mempool")
	}

	// (3) AFTER: three consensus validators, the joiner among them at power 10.
	waitItem2(t, "the CometBFT validator set to grow to 3", 90*time.Second, func() bool {
		set, err := stageFValidators(stageFRPC1)
		return err == nil && len(set) == 3
	})
	postSet, err := stageFValidators(stageFRPC1)
	if err != nil {
		t.Fatal(err)
	}
	if postSet[before.Validators[0].ConsensusPubkey] != consensusPower || postSet[before.Validators[1].ConsensusPubkey] != consensusPower {
		t.Fatalf("the original validators lost their seats: %v", postSet)
	}
	if postSet[joinerConsensus] != consensusPower {
		t.Fatalf("the joiner is not in the consensus set at power %d: %v", consensusPower, postSet)
	}
	// EQUALITY IN EVERY WAY: every member -- founder and joiner -- carries the
	// SAME voting power. A set where the joiner has less weight is the
	// second-class validator the owner ruled out.
	for key, power := range postSet {
		if power != consensusPower {
			t.Fatalf("validator %s has power %d, want %d for founder and joiner alike: %v", key, power, consensusPower, postSet)
		}
	}
	t.Logf("validator set BEFORE: %d members %v", len(preSet), keysOf(preSet))
	t.Logf("validator set AFTER : %d members %v", len(postSet), keysOf(postSet))

	// EQUALITY ACROSS NODES: all three RPCs report the SAME three-member set at
	// the same power. The set takes effect at H+2, so a node one block behind
	// legitimately still reports two -- wait for agreement rather than reading
	// at one instant.
	sameSet := func() bool {
		for _, rpc := range []string{stageFRPC2, stageFRPC3} {
			other, err := stageFValidators(rpc)
			if err != nil || len(other) != len(postSet) {
				return false
			}
			for key, power := range postSet {
				if other[key] != power {
					return false
				}
			}
		}
		return true
	}
	waitItem2(t, "all three RPCs to report the same validator set", 60*time.Second, sameSet)
	for _, rpc := range []string{stageFRPC2, stageFRPC3} {
		other, err := stageFValidators(rpc)
		if err != nil {
			t.Fatalf("read validators from %s: %v", rpc, err)
		}
		if len(other) != len(postSet) {
			t.Fatalf("%s reports %d validators, validator 1 reports %d", rpc, len(other), len(postSet))
		}
		for key, power := range postSet {
			if other[key] != power {
				t.Fatalf("%s reports %s at power %d, validator 1 reports %d", rpc, key, other[key], power)
			}
		}
	}

	// (4) all three produce blocks, and agree on the app hash at a common
	// height. Activity is generated so the assertion does not wait a minute.
	stageFSubmitRaw(t, stageFRPC1, []byte("stage-f-ping-1"))
	h1, _, _ := item2Status(stageFRPC1)
	h2, _, _ := item2Status(stageFRPC2)
	h3, _, _ := item2Status(stageFRPC3)
	waitItem2(t, "all three heights to advance together", 90*time.Second, func() bool {
		n1, _, e1 := item2Status(stageFRPC1)
		n2, _, e2 := item2Status(stageFRPC2)
		n3, _, e3 := item2Status(stageFRPC3)
		return e1 == nil && e2 == nil && e3 == nil && n1 > h1 && n2 > h2 && n3 > h3
	})
	h1, _, _ = item2Status(stageFRPC1)
	h2, _, _ = item2Status(stageFRPC2)
	h3, _, _ = item2Status(stageFRPC3)
	common := h1
	if h2 < common {
		common = h2
	}
	if h3 < common {
		common = h3
	}
	if common < 2 {
		t.Fatalf("no common height to compare: %d/%d/%d", h1, h2, h3)
	}
	app1 := stageFAppHash(t, stageFRPC1, common)
	app2 := stageFAppHash(t, stageFRPC2, common)
	app3 := stageFAppHash(t, stageFRPC3, common)
	if app1 == "" || app1 != app2 || app1 != app3 {
		t.Fatalf("app hashes at height %d differ: v1=%s v2=%s v3=%s", common, app1, app2, app3)
	}
	t.Logf("heights v1=%d v2=%d v3=%d; app hash at %d = %s on ALL THREE", h1, h2, h3, common, app1)

	// (5) the signing half, against the key the chain COMMITTED.
	params3, err := item2MeshParams(stageFMesh3 + "/state")
	if err != nil {
		t.Fatalf("read the joiner's committed state: %v", err)
	}
	if len(params3.Validators) != 3 {
		t.Fatalf("the joiner's committed roster has %d members, want 3", len(params3.Validators))
	}
	// The joiner's roster entry carries its consensus key, exactly as the
	// founders' entries do, and the joiner's own FROST share of the new cohort
	// is on ITS disk (written above under config/cohorts/cohort-2). Sign with
	// participants 2 and 3 -- the joiner's share is one of them.
	var joinerRoster *ValidatorKey
	for i := range params3.Validators {
		if params3.Validators[i].Pubkey == joinerPub {
			joinerRoster = &params3.Validators[i]
		}
	}
	if joinerRoster == nil || joinerRoster.ConsensusPubkey != joinerConsensus {
		t.Fatalf("the joiner's roster entry does not name its consensus key: %+v", joinerRoster)
	}
	if groupKeyX(params3.GroupKey) != groupKeyX(newGroup) {
		t.Fatalf("the chain committed group key %s, want the fact's %s", params3.GroupKey, newGroup)
	}
	// The joiner's OWN share is on ITS disk, for the NEW group, and its
	// participant index is derived from the committed roster -- the signer half
	// is neither copied nor weaker than a founder's.
	var cohort2 Cohort
	for _, c := range params3.Cohorts {
		if c.ID == "cohort-2" {
			cohort2 = c
		}
	}
	if cohort2.ID == "" {
		t.Fatalf("the new cohort is not in the joiner's committed state: %+v", params3.Cohorts)
	}
	jfk, jsrc, err := loadShareForCohort(homeOf(root, 2), cohort2, joinerPub, 2)
	if err != nil {
		t.Fatalf("the joiner holds no FROST share of the new cohort: %v", err)
	}
	if jfk.Participant != 3 || groupKeyX(jfk.GroupKey) != groupKeyX(newGroup) {
		t.Fatalf("the joiner's share %s is participant %d group %s, want participant 3 group %s", jsrc, jfk.Participant, jfk.GroupKey, newGroup)
	}
	// ...and it is NOT readable from a founder's home: the shares were written
	// per home, never copied.
	if _, src, err := loadShareForCohort(homeOf(root, 0), cohort2, joinerPub, 0); err == nil {
		t.Fatalf("validator 1's home serves the joiner's share (%s): the ceremony was copied, not run", src)
	}
	// Electability: settlementRank sorts EVERY roster member by pubkey; no
	// founding filter. A joiner can be rank 0 (the primary settler).
	if rank := settlementRank(params3.Validators, joinerPub); rank < 0 {
		t.Fatalf("the joiner is not electable as a settler: rank %d", rank)
	}
	t.Logf("joiner's own share: %s (participant %d, group %s); settlement rank %d of %d", jsrc, jfk.Participant, shortHex(jfk.GroupKey), settlementRank(params3.Validators, joinerPub), len(params3.Validators))
	msg := sha256.Sum256([]byte("stage-f: the new cohort signs"))
	sig, err := stageFThresholdSign(t, newKeys[1:3], []int{2, 3}, newPKP, msg[:])
	if err != nil {
		t.Fatalf("the new cohort cannot sign: %v", err)
	}
	if !schnorrVerifyHash(msg[:], params3.GroupKey, sig) {
		t.Fatal("the new cohort's aggregate does not verify under the COMMITTED group key")
	}
	t.Logf("new cohort 2-of-3 threshold signature (participants 2+3, the joiner's share among them) verifies under committed key %s", params3.GroupKey)

	// (6) additivity: a block committed BEFORE the addition keeps its exact app
	// hash, the old cohort is still there, and its shares still sign.
	if now := stageFAppHash(t, stageFRPC1, histHeight); now != histHash {
		t.Fatalf("height %d's app hash changed across the addition: %s -> %s", histHeight, histHash, now)
	}
	var oldCohort *Cohort
	for i := range params3.Cohorts {
		if params3.Cohorts[i].ID == legacyCohortID {
			oldCohort = &params3.Cohorts[i]
		}
	}
	if oldCohort == nil {
		t.Fatalf("the old cohort is gone after the addition: %+v", params3.Cohorts)
	}
	if groupKeyX(oldCohort.GroupKey) != groupKeyX(oldGroup) {
		t.Fatalf("the old cohort's key changed: %s -> %s", oldGroup, oldCohort.GroupKey)
	}
	oldSig, err := stageFThresholdSign(t, oldShares, oldShareIDs, oldPKP, msg[:])
	if err != nil {
		t.Fatalf("the old cohort can no longer sign after the addition: %v", err)
	}
	if !schnorrVerifyHash(msg[:], oldGroup, oldSig) {
		t.Fatal("the old cohort's signature no longer verifies under its committed key")
	}
	t.Logf("old cohort still signs under %s after the addition; height %d's app hash unchanged (%s)", oldGroup, histHeight, histHash)
}

// keysOf renders a set's keys in a short form for the log.
func keysOf(set map[string]int64) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		short := k
		if len(short) > 12 {
			short = short[:12]
		}
		out = append(out, fmt.Sprintf("%s:%d", short, set[k]))
	}
	return out
}
