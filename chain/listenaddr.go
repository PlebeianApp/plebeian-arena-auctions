package main

// STAGE C — the CometBFT listeners are CONFIGURABLE.
//
// WHY THIS FILE EXISTS. nodeConfig hard-coded both listeners to loopback
// (`tcp://127.0.0.1:<port>`, node.go:50,55 at 475e2cc) and `arena node` had no
// flag to change either, so a config.toml edit was silently ignored (the node
// is handed the in-memory config). Consensus traffic therefore could not cross
// machines at all. This file is the one place a bind string is resolved,
// validated and turned into the address CometBFT takes.
//
// THE DEFAULT IS THE OLD BEHAVIOUR, BYTE FOR BYTE: `-p2p-listen` and
// `-rpc-listen` default to the HOST `127.0.0.1`, and a host-only value keeps the
// validator's own port (`p2pPort(i)`/`rpcPort(i)`). A single-host run without
// flags therefore produces exactly the strings the hard-coded code produced.

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// defaultBindHost is the one default: loopback. It is also the host used for a
// node's OWN internal RPC calls when the listener is a wildcard address.
const defaultBindHost = "127.0.0.1"

// resolveListenAddr turns a -p2p-listen/-rpc-listen value into host:port.
//
// The value may be:
//
//	<host>            -> <host>:<defaultPort>   (e.g. 127.0.0.3, ::1)
//	<host:port>       -> as given               (e.g. 0.0.0.0:26656)
//	(empty)           -> 127.0.0.1:<defaultPort>
//
// Every refusal is NAMED: `bad_p2p_listen` / `bad_rpc_listen`, quoting the flag
// and the value, so a typo is identifiable rather than a CometBFT startup
// error three layers down.
//
// allowWildcard is a deliberate asymmetry. The p2p listener is a binary TCP
// listener behind the operator's firewall/ACL, and the stage's acceptance run
// requires `0.0.0.0:PORT` to appear in `ss -ltn`; the RPC listener is CometBFT's
// HTTP surface (broadcast_tx, /status), so it keeps the policy validateBindAddr
// already enforces for every other HTTP surface here: name ONE interface. A
// deployed node binds its FIPS/private address for both.
func resolveListenAddr(flagName, raw string, defaultPort int, allowWildcard bool) (string, error) {
	host, port, err := splitListen(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("bad_%s: -%s %q: %v", strings.ReplaceAll(flagName, "-", "_"), flagName, raw, err)
	}
	if port == "" {
		port = strconv.Itoa(defaultPort)
	}
	addr := net.JoinHostPort(host, port)
	if !allowWildcard {
		if err := validateBindAddr(addr); err != nil {
			return "", fmt.Errorf("bad_%s: -%s %q: %v", strings.ReplaceAll(flagName, "-", "_"), flagName, raw, err)
		}
	}
	return addr, nil
}

// splitListen splits a listen value into host and port. A host-only value has
// an empty port. A bare IPv6 literal is a HOST, not host:port, even though it
// contains colons — `::1` must become `[::1]:<port>`, not an error.
func splitListen(raw string) (host, port string, err error) {
	if raw == "" {
		return defaultBindHost, "", nil
	}
	if h, p, serr := net.SplitHostPort(raw); serr == nil {
		if h == "" {
			return "", "", fmt.Errorf("names no host (write <host>:<port> or <host>)")
		}
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("port %q is not a number between 1 and 65535", p)
		}
		return strings.Trim(h, "[]"), p, nil
	}
	if net.ParseIP(strings.Trim(raw, "[]")) != nil {
		return strings.Trim(raw, "[]"), "", nil
	}
	if !strings.Contains(raw, ":") {
		return raw, "", nil
	}
	return "", "", fmt.Errorf("is not <host> or <host:port>")
}

// validatorRPCEndpoints is the relay-ingest fan-out: ONE RPC endpoint per
// validator in the chain's own set, not the hard-coded four (`for j := range 4`,
// node.go:714 at 475e2cc) that silently skipped a 2-of-2 pair's second node and
// a fifth validator.
//
// With no -rpc-peers the endpoints are loopback and the count comes from
// `p.Validators` — the single-host default. On separate machines the operator
// names each validator's RPC endpoint with -rpc-peers, in validator order; the
// list must be exactly the set's size, because a short list means a validator
// whose mempool never receives the tx (the latency bound in nodeConfig's comment
// depends on the fan-out reaching the proposer).
func validatorRPCEndpoints(raw string, p Params) ([]string, error) {
	n := len(p.Validators)
	token := strings.TrimSpace(raw)
	if token == "" {
		out := make([]string, 0, n)
		for j := 0; j < n; j++ {
			out = append(out, fmt.Sprintf("http://%s", net.JoinHostPort(defaultBindHost, strconv.Itoa(rpcPort(j)))))
		}
		return out, nil
	}
	if n == 0 {
		return nil, fmt.Errorf("bad_rpc_peers: -rpc-peers was given but the chain holds no validator set to size it against")
	}
	parts := strings.Split(token, ",")
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		ep := strings.TrimSpace(part)
		if ep == "" {
			return nil, fmt.Errorf("bad_rpc_peers: -rpc-peers entry %d is empty: name one http://host:port per validator, in validator order", i+1)
		}
		u, err := url.Parse(ep)
		if err != nil || u.Scheme != "http" || u.Host == "" {
			return nil, fmt.Errorf("bad_rpc_peers: -rpc-peers entry %q is not an http://host:port endpoint", ep)
		}
		if _, _, err := net.SplitHostPort(u.Host); err != nil {
			return nil, fmt.Errorf("bad_rpc_peers: -rpc-peers entry %q names no port: write http://host:port", ep)
		}
		out = append(out, ep)
	}
	if len(out) != n {
		return nil, fmt.Errorf("bad_rpc_peers: -rpc-peers names %d endpoints but the chain has %d validators: the fan-out addresses one endpoint per validator, in order", len(out), n)
	}
	return out, nil
}

// parseP2PHosts parses `arena init -p2p-hosts`: the host each validator's p2p
// listener is reachable at, positional (slot i is validator i+1). Its whole
// point is a non-loopback host, which peers.txt could not previously express.
//
// The port is NOT part of this value: a validator's p2p port is derived from its
// index exactly as before (p2pPort(i)), so a single-host init keeps its old
// peers.txt byte for byte.
func parseP2PHosts(raw string, n int) ([]string, error) {
	if n <= 0 {
		return nil, fmt.Errorf("bad_p2p_hosts: cannot name hosts for %d validators", n)
	}
	token := strings.TrimSpace(raw)
	if token == "" {
		out := make([]string, n)
		for i := range out {
			out[i] = defaultBindHost
		}
		return out, nil
	}
	parts := strings.Split(token, ",")
	if len(parts) != n {
		return nil, fmt.Errorf("bad_p2p_hosts: -p2p-hosts names %d hosts for %d validators: name one host per validator, in validator order (or omit it for 127.0.0.1)", len(parts), n)
	}
	out := make([]string, n)
	for i, part := range parts {
		h := strings.TrimSpace(part)
		if h == "" {
			return nil, fmt.Errorf("bad_p2p_hosts: -p2p-hosts entry %d is empty: name a host there, or omit the flag for 127.0.0.1", i+1)
		}
		if strings.Contains(h, ":") && net.ParseIP(strings.Trim(h, "[]")) == nil {
			return nil, fmt.Errorf("bad_p2p_hosts: -p2p-hosts entry %d %q names a port: this flag is the HOST only (the port is derived from -i as p2pPort(i))", i+1, h)
		}
		switch h {
		case "0.0.0.0", "::", "0:0:0:0:0:0:0:0":
			return nil, fmt.Errorf("bad_p2p_hosts: -p2p-hosts entry %d is the wildcard %q, which no peer can dial: name the address the validator is reachable at", i+1, h)
		}
		out[i] = strings.Trim(h, "[]")
	}
	return out, nil
}

// persistentPeerEntries builds validator self's peers.txt entries: every OTHER
// validator at its configured host and its index-derived p2p port. The writer
// used to hard-code 127.0.0.1 (node.go:336 at 475e2cc), which made peers.txt
// unusable off the single host.
func persistentPeerEntries(nodeIDs, hosts []string, self int) []string {
	var peers []string
	for j := range nodeIDs {
		if j == self || j >= len(hosts) {
			continue
		}
		peers = append(peers, fmt.Sprintf("%s@%s", nodeIDs[j], net.JoinHostPort(hosts[j], strconv.Itoa(p2pPort(j)))))
	}
	return peers
}
