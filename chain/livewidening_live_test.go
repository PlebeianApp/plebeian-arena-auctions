package main

// STAGE F LIVE ACCEPTANCE — THE REMAINING PIECE: a RUNNING 2-validator gateway
// admits a THIRD validator and starts it with NO RESTART.
//
// The three-process Stage F acceptance proves CometBFT widens. This one proves
// the CLI supervisor widens with it: the gateway is started on a 2-validator
// genesis, the third validator's home is prepared but NOT in the committed set,
// and only after the membership fact commits does the gateway's poll of the
// committed Params start the third `arena node`.
//
// It is GATED because it spawns a real gateway plus three node processes and
// takes ~2-3 minutes:
//
//	STAGE_F_LIVE=1 ARENA_FROST=... go test -count=1 -run TestStageFLiveGatewayWidensToThirdValidator -v
//
// WHAT IT ASSERTS:
//  1. the gateway starts TWO validators and they produce blocks;
//  2. validator 3's RPC is SILENT before the fact -- the initial table did not
//     start a slot the genesis roster does not name;
//  3. after the membership fact commits, the RUNNING gateway starts validator 3
//     (its RPC answers with a 3-member set), with exactly one start in its log
//     and no second start on the next poll;
//  4. all three produce blocks and agree on the app hash at a common height.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

func TestStageFLiveGatewayWidensToThirdValidator(t *testing.T) {
	if os.Getenv("STAGE_F_LIVE") != "1" {
		t.Skip("set STAGE_F_LIVE=1 to run the gateway-widening acceptance (spawns three nodes on 26656/26666/26676)")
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

	// The joining validator's home: its OWN keys, the chain's genesis, the two
	// validators' node ids. It is NOT in the committed roster yet, so the
	// gateway must not start it from its startup table.
	joinerPub, joinerConsensus := stageFWriteJoinerHome(t, root, 2)

	// The new cohort's ceremony material: a real 3-of-2 DKG, written per home
	// under the cohort id the fact names.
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

	// Start the RUNNING gateway. It supervises the validators; it is never
	// restarted below, so every widening proved here is the live loop's.
	gwLog := filepath.Join(t.TempDir(), "gateway.log")
	gwf, err := os.Create(gwLog)
	if err != nil {
		t.Fatal(err)
	}
	meshPeers := "127.0.0.1:7101,127.0.0.1:7102,127.0.0.1:7103"
	gw := exec.Command(bin, "gateway", "-root", root, "-dev", "-addr", "127.0.0.1:8099",
		"-mesh-host", "127.0.0.1", "-mesh-peers", meshPeers, "-mint", mint)
	gw.Env = append(os.Environ(), "ARENA_FROST="+frost)
	gw.Stdout, gw.Stderr = gwf, gwf
	if err := gw.Start(); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	t.Cleanup(func() {
		// SIGTERM, not SIGKILL: the gateway stops its children on SIGTERM, so a
		// kill would orphan three node processes.
		_ = gw.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- gw.Wait() }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			_ = gw.Process.Kill()
			<-done
		}
		gwf.Close()
		if t.Failed() {
			if b, err := os.ReadFile(gwLog); err == nil {
				lines := strings.Split(strings.TrimSpace(string(b)), "\n")
				if len(lines) > 60 {
					lines = lines[len(lines)-60:]
				}
				t.Logf("gateway log (tail):\n%s", strings.Join(lines, "\n"))
			}
		}
	})

	// (1) BEFORE: the gateway's startup table is the genesis roster -- two
	// validators, producing blocks.
	waitItem2(t, "the gateway to start both validators", 120*time.Second, func() bool {
		h1, _, e1 := item2Status(stageFRPC1)
		h2, _, e2 := item2Status(stageFRPC2)
		return e1 == nil && e2 == nil && h1 >= 1 && h2 >= 1
	})

	// (2) validator 3 is NOT running: the startup table did not invent a slot.
	if _, err := stageFValidators(stageFRPC3); err == nil {
		t.Fatal("validator 3 answered before it was admitted: the gateway started a slot the committed roster does not name")
	}
	if b, err := os.ReadFile(gwLog); err == nil && strings.Contains(string(b), "validator 3 started") {
		t.Fatal("the gateway started validator 3 from its startup table, before the membership fact")
	}

	// The historical app hash baseline: the header of block 2+ carries a real
	// app hash, and it must survive the addition unchanged.
	waitItem2(t, "height 2 so a block header carries a real app hash", 60*time.Second, func() bool {
		h, _, err := item2Status(stageFRPC1)
		return err == nil && h >= 2
	})
	histHeight, _, _ := item2Status(stageFRPC1)
	histHash := stageFAppHash(t, stageFRPC1, histHeight)
	if histHash == "" || len(histHash) != 64 {
		t.Fatalf("the historical app hash at height %d is %q, not a sha256", histHeight, histHash)
	}

	// (3) the membership fact, built from the join objects exactly as the CLI
	// drives them: members are the two current validators + the joiner, and the
	// joiner's entry carries its ed25519 consensus key.
	keys := map[string]*btcec.PrivateKey{}
	for i := 0; i < 2; i++ {
		sk, pub := readItem2VerdictKey(t, filepath.Join(homeOf(root, i), "config", "verdict_key.json"))
		keys[pub] = sk
	}
	joinerSk, err := loadJoinKey(filepath.Join(homeOf(root, 2), "config", "verdict_key.json"))
	if err != nil {
		t.Fatalf("load joiner verdict key: %v", err)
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

	// (4) THE HEART: the RUNNING gateway starts validator 3 without a restart.
	waitItem2(t, "the running gateway to start validator 3", 120*time.Second, func() bool {
		set, err := stageFValidators(stageFRPC3)
		return err == nil && len(set) == 3
	})
	postSet, err := stageFValidators(stageFRPC3)
	if err != nil {
		t.Fatalf("read validators from the newly started validator: %v", err)
	}
	if len(postSet) != 3 || postSet[joinerConsensus] != consensusPower {
		t.Fatalf("validator 3 is not in the consensus set at power %d: %v", consensusPower, postSet)
	}

	// The gateway log names the change, and only once: a second poll of the
	// same committed roster must not restart it.
	if b, err := os.ReadFile(gwLog); err != nil {
		t.Fatalf("read gateway log: %v", err)
	} else {
		if n := strings.Count(string(b), "validator 3 started"); n != 1 {
			t.Fatalf("gateway log has %d starts of validator 3, want exactly 1", n)
		}
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "gateway:") {
				t.Logf("gateway log: %s", line)
			}
		}
	}
	time.Sleep(2 * time.Second)
	if b, err := os.ReadFile(gwLog); err != nil {
		t.Fatalf("read gateway log: %v", err)
	} else if n := strings.Count(string(b), "validator 3 started"); n != 1 {
		t.Fatalf("the live loop restarted validator 3: %d starts after an identical poll", n)
	}
	if _, err := stageFValidators(stageFRPC3); err != nil {
		t.Fatalf("validator 3 stopped after an identical poll: %v", err)
	}

	// EQUALITY ACROSS NODES: all three report the same three-member set at the
	// same power. The set takes effect at H+2, so wait for agreement.
	sameSet := func() bool {
		for _, rpc := range []string{stageFRPC1, stageFRPC2} {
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

	// (5) all three produce blocks and agree on the app hash at a common height.
	stageFSubmitRaw(t, stageFRPC1, []byte("stage-f-gateway-widening"))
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

	// (6) additivity: the pre-addition block's app hash is unchanged.
	if now := stageFAppHash(t, stageFRPC1, histHeight); now != histHash {
		t.Fatalf("height %d's app hash changed across the addition: %s -> %s", histHeight, histHash, now)
	}
}
