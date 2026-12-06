package main

// STAGE C — configurable CometBFT p2p/RPC binds.
//
// These tests are written FIRST (the programme's standing rule): they name the
// contract the flags must satisfy. At the time they were added the functions
// under test did not exist, so the first run failed to COMPILE — that is not
// behavioural evidence and is reported as such. The behavioural evidence is
// the acceptance run in the report (ss -ltn and a real two-root consensus run).

import (
	"fmt"
	"strings"
	"testing"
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

// TestRPCEndpointsDeriveFromTheValidatorSet replaces the hard-coded `for j :=
// range 4` fan-out: the number of endpoints is the chain's validator count, not
// four. A 2-of-2 chain must fan out to 2 endpoints, a 5-validator chain to 5.
func TestRPCEndpointsDeriveFromTheValidatorSet(t *testing.T) {
	for _, n := range []int{2, 4, 5} {
		p := Params{}
		for i := 0; i < n; i++ {
			p.Validators = append(p.Validators, ValidatorKey{Pubkey: strings.Repeat("a", 64), Name: validatorLabel(i), Index: i + 1})
		}
		got, err := validatorRPCEndpoints("", p)
		if err != nil {
			t.Fatalf("%d validators: %v", n, err)
		}
		if len(got) != n {
			t.Fatalf("%d validators produced %d RPC endpoints (%v), want %d: the fan-out must be derived from the set", n, len(got), got, n)
		}
		for i := range n {
			want := fmt.Sprintf("http://127.0.0.1:%d", rpcPort(i))
			if got[i] != want {
				t.Fatalf("%d validators: endpoint %d = %q, want %q", n, i, got[i], want)
			}
		}
	}
}

// TestRPCPeersOverrideAcceptsRemoteHosts: a cross-machine validator set names
// its peers' RPC endpoints, and the list must be exactly the set's size.
func TestRPCPeersOverrideAcceptsRemoteHosts(t *testing.T) {
	p := Params{Validators: []ValidatorKey{{Index: 1}, {Index: 2}}}
	got, err := validatorRPCEndpoints("http://127.0.0.2:26657,http://127.0.0.3:26667", p)
	if err != nil {
		t.Fatalf("remote rpc peers refused: %v", err)
	}
	if len(got) != 2 || got[1] != "http://127.0.0.3:26667" {
		t.Fatalf("endpoints = %v, want the two named remote endpoints in order", got)
	}
	if _, err := validatorRPCEndpoints("http://127.0.0.2:26657", p); err == nil || !strings.Contains(err.Error(), "bad_rpc_peers") {
		t.Fatalf("a list smaller than the validator set must be refused by name, got %v", err)
	}
	if _, err := validatorRPCEndpoints("127.0.0.2:26657,127.0.0.3:26667", p); err == nil || !strings.Contains(err.Error(), "bad_rpc_peers") {
		t.Fatalf("an endpoint without a scheme must be refused by name, got %v", err)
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
