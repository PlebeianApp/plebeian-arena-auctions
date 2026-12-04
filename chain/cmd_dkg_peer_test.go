package main

import "testing"

// The operator copies the address that `fipsctl address` printed, which for the
// FIPS mesh is a bare IPv6 address with no brackets. Requiring brackets would put
// the trap on the most common form and is exactly the defect the two-box run
// surfaced — so the parser must accept BOTH forms.
func TestPeerAddressAcceptsBracketedAndBareIPv6(t *testing.T) {
	const npub = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	const bare = "fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb"
	const want = "[fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb]:7201"

	// The evidence that this is a real defect rather than a hypothetical: the
	// BARE form is what the two-box run tripped over, and it must now work.
	for _, form := range []string{
		"[" + bare + "]:7201", // bracketed (what the runbook originally demanded)
		bare + ":7201",        // bare — the form the operator actually has
	} {
		p, err := parsePeerFlag("2:" + npub + ":" + form)
		if err != nil {
			t.Fatalf("parsePeerFlag(%q) failed: %v", form, err)
		}
		if p.addr != want {
			t.Errorf("address %q normalised to %q, want %q", form, p.addr, want)
		}
		if p.id != 2 {
			t.Errorf("id = %d, want 2", p.id)
		}
		if p.npub != npub {
			t.Errorf("npub = %q, want %q", p.npub, npub)
		}
	}
}

// A normalised address must be usable as a URL host, which is how the round push
// reaches the peer. A bare IPv6 host in a URL is not a valid URL, so the push
// would fail for a reason unrelated to the network.
func TestNormalisedPeerAddressIsURLSafe(t *testing.T) {
	const npub = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	p, err := parsePeerFlag("2:" + npub + ":fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb:7201")
	if err != nil {
		t.Fatal(err)
	}
	// A bracketed host is the only form that is legal here.
	if p.addr[0] != '[' {
		t.Errorf("address %q is not bracketed, so http://%s/... is a malformed URL", p.addr, p.addr)
	}
}

// Ordinary IPv4 and hostname forms must keep working — this is a widening of what
// is accepted, never a narrowing.
func TestPeerAddressStillAcceptsIPv4AndHostnames(t *testing.T) {
	const npub = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	for _, form := range []string{"127.0.0.1:7201", "peer.example:7201", "[::1]:7201"} {
		p, err := parsePeerFlag("1:" + npub + ":" + form)
		if err != nil {
			t.Errorf("parsePeerFlag(%q) regressed: %v", form, err)
			continue
		}
		if p.addr != form {
			t.Errorf("address %q was rewritten to %q; an already-valid form must be left alone", form, p.addr)
		}
	}
}

// A genuinely malformed address must still be refused rather than half-parsed
// into something that later fails obscurely at dial time.
func TestPeerAddressStillRefusesGarbage(t *testing.T) {
	const npub = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	for _, form := range []string{"", "noseparator", "host:", ":7201notaport"} {
		if p, err := parsePeerFlag("1:" + npub + ":" + form); err == nil {
			t.Errorf("parsePeerFlag accepted %q as %q, want a refusal", form, p.addr)
		}
	}
}

// The bare-IPv6 split is a HEURISTIC — "take the last colon-field as the port" —
// and the audit reproduced four inputs where it guesses wrong, all of which were
// ACCEPTED and then failed inside the push URL, where the retry loop treats a
// parse error as transient. Each therefore cost the full deadline and reported a
// network fault. Taking the wrong field must be refused, not forwarded.
func TestBareIPv6SplitRefusesAnImpossibleHost(t *testing.T) {
	const npub = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	// Each of these has NO port, or an extra colon-field: the split cannot know
	// which, so it must refuse rather than guess.
	for _, form := range []string{"2001:db8::1234", "::1", "fd85::1", "127.0.0.1:80:8080"} {
		p, err := parsePeerFlag("1:" + npub + ":" + form)
		if err == nil {
			t.Errorf("accepted %q as %q — no port was given, so this fails later, slowly, as a network error", form, p.addr)
		}
	}
	// The intended forms must all still work.
	ok := map[string]string{
		"fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb:7201":   "[fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb]:7201",
		"[fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb]:7201": "[fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb]:7201",
		"[::1]:7201":        "[::1]:7201",
		"127.0.0.1:7201":    "127.0.0.1:7201",
		"peer.example:7201": "peer.example:7201",
	}
	for form, want := range ok {
		p, err := parsePeerFlag("1:" + npub + ":" + form)
		if err != nil {
			t.Errorf("refused a valid address %q: %v", form, err)
			continue
		}
		if p.addr != want {
			t.Errorf("%q normalised to %q, want %q", form, p.addr, want)
		}
	}
}

// A signed port is ACCEPTED BY Atoi, so it passed a numeric range check and then
// produced an address whose URL would not parse — and the retry loop hammered that
// unparseable address for the whole deadline. The operator's stray "+" therefore
// cost three minutes and then read like a network fault. The port must be digits,
// not merely a number.
func TestPeerPortMustBeDigitsNotMerelyNumeric(t *testing.T) {
	const npub = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	for _, port := range []string{"+7201", "-7201", "7 201", "0x1c21", "7201\n"} {
		p, err := parsePeerFlag("1:" + npub + ":host:" + port)
		if err == nil {
			t.Errorf("accepted port %q as %q — this fails at dial time, slowly, and looks like a network fault", port, p.addr)
		}
	}
	// And the ordinary forms must still work.
	for _, port := range []string{"1", "7201", "65535"} {
		if _, err := parsePeerFlag("1:" + npub + ":host:" + port); err != nil {
			t.Errorf("refused a valid port %q: %v", port, err)
		}
	}
	// The range is still enforced.
	for _, port := range []string{"0", "65536"} {
		if _, err := parsePeerFlag("1:" + npub + ":host:" + port); err == nil {
			t.Errorf("accepted out-of-range port %q", port)
		}
	}
}
