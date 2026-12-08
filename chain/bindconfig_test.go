package main

// STAGE C — configurable CometBFT p2p/RPC binds.
//
// These tests are written FIRST (the programme's standing rule): they name the
// contract the flags must satisfy. At the time they were added the functions
// under test did not exist, so the first run failed to COMPILE — that is not
// behavioural evidence and is reported as such. The behavioural evidence is
// the acceptance run in the report (ss -ltn and a real two-root consensus run).

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestBindDefaultsReproduceTheHardCodedLoopbackAddresses is the EQUIVALENCE
// test: with no flags, every validator's listeners must be the exact strings
// nodeConfig hard-coded before this change (node.go:50,55 at 475e2cc).
func TestBindDefaultsReproduceTheHardCodedLoopbackAddresses(t *testing.T) {
	if defaultBindHost != "127.0.0.1" {
		t.Fatalf("defaultBindHost = %q, want 127.0.0.1: the default run must be byte-for-byte the old one", defaultBindHost)
	}
	for i := 0; i < 4; i++ {
		p2pAddr, err := resolveListenAddr("p2p-listen", defaultBindHost, p2pPort(i), true)
		if err != nil {
			t.Fatalf("resolveListenAddr(p2p, %d): %v", i, err)
		}
		wantP2P := fmt.Sprintf("127.0.0.1:%d", p2pPort(i))
		if p2pAddr != wantP2P {
			t.Fatalf("default p2p bind for validator %d = %q, want %q", i+1, p2pAddr, wantP2P)
		}
		rpcAddr, err := resolveListenAddr("rpc-listen", defaultBindHost, rpcPort(i), false)
		if err != nil {
			t.Fatalf("resolveListenAddr(rpc, %d): %v", i, err)
		}
		wantRPC := fmt.Sprintf("127.0.0.1:%d", rpcPort(i))
		if rpcAddr != wantRPC {
			t.Fatalf("default rpc bind for validator %d = %q, want %q", i+1, rpcAddr, wantRPC)
		}
		c := nodeConfig(t.TempDir(), i, "", p2pAddr, rpcAddr)
		if got, want := c.P2P.ListenAddress, "tcp://"+wantP2P; got != want {
			t.Fatalf("default P2P.ListenAddress = %q, want the pre-change %q", got, want)
		}
		if got, want := c.RPC.ListenAddress, "tcp://"+wantRPC; got != want {
			t.Fatalf("default RPC.ListenAddress = %q, want the pre-change %q", got, want)
		}
	}
}

// TestConfiguredBindsReachNodeConfig proves a non-loopback host survives into
// the CometBFT config with the tcp:// scheme the node requires.
func TestConfiguredBindsReachNodeConfig(t *testing.T) {
	p2pAddr, err := resolveListenAddr("p2p-listen", "0.0.0.0:26656", p2pPort(0), true)
	if err != nil {
		t.Fatalf("wildcard p2p bind refused: %v", err)
	}
	rpcAddr, err := resolveListenAddr("rpc-listen", "127.0.0.3", rpcPort(1), false)
	if err != nil {
		t.Fatalf("named rpc bind refused: %v", err)
	}
	c := nodeConfig(t.TempDir(), 1, "", p2pAddr, rpcAddr)
	if got, want := c.P2P.ListenAddress, "tcp://0.0.0.0:26656"; got != want {
		t.Fatalf("P2P.ListenAddress = %q, want %q", got, want)
	}
	if got, want := c.RPC.ListenAddress, "tcp://127.0.0.3:26667"; got != want {
		t.Fatalf("RPC.ListenAddress = %q, want %q (validator 2's own port, host-only flag)", got, want)
	}
}

// TestMalformedBindsAreRefusedByName: every refusal carries a stable name and
// the flag that produced it, so an operator can find the offending argument.
func TestMalformedBindsAreRefusedByName(t *testing.T) {
	cases := []struct {
		flag    string
		raw     string
		wantTok string
	}{
		{"p2p-listen", "127.0.0.1:notaport", "bad_p2p_listen"},
		{"p2p-listen", "127.0.0.1:0", "bad_p2p_listen"},
		{"p2p-listen", "127.0.0.1:70000", "bad_p2p_listen"},
		{"p2p-listen", ":26656", "bad_p2p_listen"},
		{"p2p-listen", "127.0.0.1:26656:extra", "bad_p2p_listen"},
		{"rpc-listen", "0.0.0.0:26657", "bad_rpc_listen"},
		{"rpc-listen", "::", "bad_rpc_listen"},
		{"rpc-listen", "localhost:abc", "bad_rpc_listen"},
	}
	for _, tc := range cases {
		allowWildcard := tc.flag == "p2p-listen"
		def := p2pPort(0)
		if tc.flag == "rpc-listen" {
			def = rpcPort(0)
		}
		_, err := resolveListenAddr(tc.flag, tc.raw, def, allowWildcard)
		if err == nil {
			t.Errorf("resolveListenAddr(%s, %q) = nil error, want %s", tc.flag, tc.raw, tc.wantTok)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantTok) {
			t.Errorf("resolveListenAddr(%s, %q) error = %q, want it to name %s", tc.flag, tc.raw, err, tc.wantTok)
		}
		if !strings.Contains(err.Error(), tc.flag) {
			t.Errorf("resolveListenAddr(%s, %q) error = %q, want it to quote -%s", tc.flag, tc.raw, err, tc.flag)
		}
	}
}

// TestBareIPv6HostGetsTheValidatorPort keeps the host-only form usable for an
// IPv6 bind, where a bare ::1 contains colons that must not be read as a port.
func TestBareIPv6HostGetsTheValidatorPort(t *testing.T) {
	got, err := resolveListenAddr("p2p-listen", "::1", p2pPort(0), true)
	if err != nil {
		t.Fatalf("resolveListenAddr(::1): %v", err)
	}
	if want := "[::1]:26656"; got != want {
		t.Fatalf("resolveListenAddr(::1) = %q, want %q", got, want)
	}
}

// TestLocalRPCEndpointFollowsRPClisten replaces the per-validator fan-out
// tests: the node's relay-ingest target is its OWN endpoint, derived from the
// address CometBFT binds, so it tracks -rpc-listen instead of hardcoding
// loopback or naming a peer.
func TestLocalRPCEndpointFollowsRPClisten(t *testing.T) {
	cases := []struct{ bind, want string }{
		{"127.0.0.1:26667", "http://127.0.0.1:26667"},
		{"[fdc7::1]:26657", "http://[fdc7::1]:26657"},
		{"10.0.0.2:26657", "http://10.0.0.2:26657"},
	}
	for _, tc := range cases {
		if got := localRPCEndpoint(tc.bind); got != tc.want {
			t.Fatalf("localRPCEndpoint(%q) = %q, want %q", tc.bind, got, tc.want)
		}
	}
}

// TestLocalEndpointIsReachableForEveryValidatorIndex is the invariant whose
// violation was the defect: for every validator index the derived endpoint is
// the address CometBFT actually binds (resolveListenAddr from -rpc-listen), not
// a hardcoded loopback port and never a peer's host.
func TestLocalEndpointIsReachableForEveryValidatorIndex(t *testing.T) {
	for i := range 5 {
		bind, err := resolveListenAddr("rpc-listen", defaultBindHost, rpcPort(i), false)
		if err != nil {
			t.Fatalf("resolveListenAddr(rpc-listen, %d): %v", i, err)
		}
		if got, want := localRPCEndpoint(bind), "http://"+bind; got != want {
			t.Fatalf("validator %d: localRPCEndpoint(%q) = %q, want the bound address %q", i+1, bind, got, want)
		}
	}
}

// TestRPCPeersFlagIsGone: `arena node`'s flag set no longer defines -rpc-peers,
// so an env file that still names it is refused at startup. cmdNode parses with
// flag.ExitOnError, which exits the process, so the check runs in a child
// process: the parent asserts the child exits 2 with the undefined-flag message.
func TestRPCPeersFlagIsGone(t *testing.T) {
	if os.Getenv("ARENA_TEST_RPC_PEERS_FLAG") == "1" {
		// Child: cmdNode parses and must exit(2) before it touches the chain.
		cmdNode([]string{"-rpc-peers", "http://127.0.0.1:26657"})
		t.Fatal("cmdNode returned; -rpc-peers was accepted, so the flag still exists")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRPCPeersFlagIsGone$")
	child.Env = append(os.Environ(), "ARENA_TEST_RPC_PEERS_FLAG=1")
	out, err := child.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	if !ok {
		t.Fatalf("child did not fail as expected (err=%v): cmdNode accepted -rpc-peers?\n%s", err, out)
	}
	if code := exit.ExitCode(); code != 2 {
		t.Fatalf("child exit code = %d, want 2 (flag.ExitOnError on an unknown flag)\n%s", code, out)
	}
	if !strings.Contains(string(out), "flag provided but not defined: -rpc-peers") {
		t.Fatalf("child output did not name the undefined flag:\n%s", out)
	}
}

// TestP2PHostsAcceptNonLoopbackAndRefuseWildcard is the peers.txt half: the
// init writer can now place a validator on another machine, but a wildcard is
// not an address anyone can dial.
func TestP2PHostsAcceptNonLoopbackAndRefuseWildcard(t *testing.T) {
	hosts, err := parseP2PHosts("127.0.0.2,127.0.0.3", 2)
	if err != nil {
		t.Fatalf("non-loopback hosts refused: %v", err)
	}
	if hosts[0] != "127.0.0.2" || hosts[1] != "127.0.0.3" {
		t.Fatalf("hosts = %v, want [127.0.0.2 127.0.0.3]", hosts)
	}
	if hosts, err := parseP2PHosts("", 2); err != nil || len(hosts) != 2 || hosts[0] != "127.0.0.1" || hosts[1] != "127.0.0.1" {
		t.Fatalf("empty -p2p-hosts = %v, %v; want two 127.0.0.1 defaults", hosts, err)
	}
	for _, bad := range []struct {
		raw string
		n   int
	}{
		{"0.0.0.0,127.0.0.3", 2},         // nobody can dial a wildcard
		{"127.0.0.2", 2},                 // one host for two validators
		{"127.0.0.2,,127.0.0.3", 3},      // an empty slot
		{"127.0.0.2:26656,127.0.0.3", 2}, // a port is not a host
	} {
		if _, err := parseP2PHosts(bad.raw, bad.n); err == nil || !strings.Contains(err.Error(), "bad_p2p_hosts") {
			t.Errorf("parseP2PHosts(%q, %d) error = %v, want bad_p2p_hosts", bad.raw, bad.n, err)
		}
	}
}

// TestPeerListWriterEmitsNonLoopbackHosts closes the loop: the entries cmdInit
// writes must parse with CometBFT's own reader, which is what the node hands
// the flag value to.
func TestPeerListWriterEmitsNonLoopbackHosts(t *testing.T) {
	ids := []string{strings.Repeat("a1", 20), strings.Repeat("b2", 20)}
	hosts := []string{"127.0.0.2", "127.0.0.3"}
	peers := persistentPeerEntries(ids, hosts, 0)
	if len(peers) != 1 {
		t.Fatalf("validator 1 peers = %v, want only validator 2", peers)
	}
	want := ids[1] + "@127.0.0.3:26666"
	if peers[0] != want {
		t.Fatalf("peer entry = %q, want %q", peers[0], want)
	}
	body := formatPersistentPeers(peers)
	addrs, err := parsePersistentPeersText(body)
	if err != nil {
		t.Fatalf("CometBFT's reader refuses the written peers.txt body %q: %v", body, err)
	}
	if len(addrs) != 1 || addrs[0].IP.String() != "127.0.0.3" || addrs[0].Port != 26666 {
		t.Fatalf("parsed peers = %+v, want one at 127.0.0.3:26666", addrs)
	}
}
