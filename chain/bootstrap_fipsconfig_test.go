package main

// THE GENERATED fips.yaml, AND THE TWO WAYS IT USED TO MISLEAD.
//
// Both findings come from the first real two-machine run (2026-12-07), and both
// are the same shape: the config SAID one thing and FIPS did another, silently.
//
//  1. `transports.udp.external_addr` is IGNORED unless
//     `transports.udp.public: true` is set. A generator that writes the address
//     alone leaves the node advertising `nat` while the operator believes they
//     declared a public endpoint.
//  2. A peer that is PUBLIC advertises a concrete udp endpoint, not `udp:nat`.
//     Rendering such a peer as `addr: "nat"` made the node retry NAT traversal
//     against it every 10s and log `NAT traversal failed … advert does not
//     contain udp:nat endpoint` forever. It fell back to via_nostr and still
//     worked, so the fault was NOISE, not loss — but a loop that says "failed"
//     every ten seconds trains an operator to ignore the log.
//
// This file references `renderFIPSConfig` with its third parameter and
// `bootstrapPeer.Addr`, neither of which exists before the change, so before the
// implementation it fails to COMPILE. That is compile-level evidence.

import (
	"strings"
	"testing"
)

func TestRenderFIPSConfigSetsPublicAndExternalAddrTogether(t *testing.T) {
	npub := fipsTestNPub(t)
	peers := []bootstrapPeer{{Alias: "validator-a", Npub: npub, Addr: "203.0.113.7:2121"}}
	got := string(renderFIPSConfig(peers, "wss://relay.example", "198.51.100.4:2121"))

	// THE PAIRING THAT MATTERS: external_addr is dead without public: true, so
	// both are written or neither is.
	if !strings.Contains(got, "public: true") {
		t.Fatalf("the generated config declares an external_addr without `public: true`, so FIPS IGNORES it and the node silently advertises `nat`:\n%s", got)
	}
	if !strings.Contains(got, `external_addr: "198.51.100.4:2121"`) {
		t.Fatalf("the generated config does not carry the declared udp endpoint:\n%s", got)
	}
	// AND THE PEER'S DECLARED ENDPOINT, not `nat`: that is what removes the
	// per-10s NAT-traversal loop against a peer that is public.
	if strings.Contains(got, `addr: "nat"`) {
		t.Fatalf("a peer with a DECLARED public endpoint was still rendered as `nat`, which reintroduces the NAT-traversal loop:\n%s", got)
	}
	if !strings.Contains(got, `addr: "203.0.113.7:2121"`) {
		t.Fatalf("the generated config does not carry the peer's declared endpoint:\n%s", got)
	}
	// DETERMINISM: the bytes are compared on every run, so an unchanged plan
	// must be byte-identical.
	if again := string(renderFIPSConfig(peers, "wss://relay.example", "198.51.100.4:2121")); again != got {
		t.Fatal("renderFIPSConfig is not deterministic")
	}

	// WITHOUT -udp-external: NEITHER is written. A NATed host must not be
	// handed a half-declaration.
	plain := string(renderFIPSConfig(peers, "wss://relay.example", ""))
	if strings.Contains(plain, "external_addr") || strings.Contains(plain, "public: true") {
		t.Fatalf("a host with no declared public endpoint was given one:\n%s", plain)
	}
	// A peer with NO declared endpoint is still `nat`: that is the FIPS
	// convention for "discover it over Nostr, then traverse".
	natty := string(renderFIPSConfig([]bootstrapPeer{{Alias: "validator-b", Npub: npub}}, "wss://relay.example", ""))
	if !strings.Contains(natty, `addr: "nat"`) {
		t.Fatalf("a peer with no declared endpoint lost its `nat` discovery address:\n%s", natty)
	}
}

func TestParseBootstrapPeerAcceptsADeclaredPublicEndpoint(t *testing.T) {
	npub := fipsTestNPub(t)

	peer, err := parseBootstrapPeer("validator-a="+npub+"@203.0.113.7:2121", 0)
	if err != nil {
		t.Fatalf("parse a peer with a declared endpoint: %v", err)
	}
	if peer.Alias != "validator-a" || peer.Npub != npub || peer.Addr != "203.0.113.7:2121" {
		t.Fatalf("parsed %+v, want alias/npub/endpoint", peer)
	}
	// The bare forms still work, with no endpoint.
	bare, err := parseBootstrapPeer(npub, 0)
	if err != nil {
		t.Fatalf("parse a bare npub: %v", err)
	}
	if bare.Addr != "" || bare.Alias != "peer-1" {
		t.Fatalf("a bare npub parsed as %+v, want the default alias and no endpoint", bare)
	}

	// A malformed endpoint is REFUSED BY NAME rather than written into the YAML
	// scalar, where it would either break the file or silently produce an
	// unreachable peer.
	for _, bad := range []string{
		npub + "@203.0.113.7",                  // no port
		npub + "@203.0.113.7:0",                // port outside 1..65535
		npub + "@:2121",                        // no host
		npub + "@host:70000",                   // port outside 1..65535
		npub + "@203.0.113.7:2121\nevil: true", // an injection attempt
	} {
		if _, err := parseBootstrapPeer(bad, 0); err == nil {
			t.Fatalf("a malformed endpoint was accepted: %q", bad)
		} else if !strings.Contains(err.Error(), "bootstrap_bad_peer") {
			t.Fatalf("a malformed endpoint was refused, but not by name: %v", err)
		}
	}
}
