package main

// THE MESH ADDRESS TABLE — keyed by IDENTITY, not by list position.
//
// WHY THIS FILE EXISTS. A FROST round addresses the members of a COHORT. Before
// this table, `-mesh-peers` was parsed into a FIXED FOUR-SLOT array and the
// coordinator dialled `peers[i]` for the i-th member of the cohort. Two
// consequences, both liveness faults (nothing ever signs incorrectly):
//
//   - a cohort larger than four had NO slot for its fifth member, so the round
//     reported it unreachable and no aggregate was ever produced, even though
//     the machine was up;
//   - a cohort whose member order differs from the flag order (members sort by
//     their own `Index`, the flag is written in chain order) sent its round to
//     the WRONG machine — caught by the named `mis-addressed:` refusal in
//     frost.go, but only after the round had already failed.
//
// THE FORMAT IS COMETBFT'S, KEYED BY THE ROSTER IDENTITY. CometBFT's
// `persistent_peers` is a comma-separated list of `id@host:port` (peers.go, and
// cmdInit writes it that way), so operators already read this shape; there is
// precedent to follow rather than invent. The id here is the ROSTER PUBKEY —
// 64 lower-case hex, the same string that appears in `Params.Validators[].pubkey`
// and `Cohort.Members[].pubkey` — and NOT a CometBFT node id, because the roster
// pubkey is the identity a FROST round is authorised by and verified against
// (meshenvelope.go: the signed envelope names a participant and its roster key),
// and it is the identity the committed chain actually holds. A CometBFT node id
// is neither committed nor checked.
//
// An entry is either
//
//	<roster pubkey>@<host:port>   addressed BY IDENTITY
//	<host:port>                   POSITIONAL: slot i is participant i+1
//
// and the two forms may be mixed; the identity entry wins for the member it
// names. There is NO limit on the number of entries.
//
// THE POSITIONAL FORM IS THE LOCAL-DEVELOPMENT DEFAULT AND IS POSITIONAL BY
// DEFINITION. With no flag at all the table is the four loopback listeners of
// the single-host layout, and a positional list is padded with those loopback
// defaults up to four slots — exactly what the four-slot array did, so local
// development and the current four-machine deployment are unchanged. Padding
// applies ONLY to the positional-only form: a flag that names any identity is
// taken literally, and a member with no entry is refused BY NAME rather than
// silently sent to a loopback address.

import (
	"fmt"
	"net"
	"strings"
)

// meshLoopbackSlots is how many loopback listeners defaultMeshPeers names: one
// per validator in the single-host four-validator layout.
const meshLoopbackSlots = 4

// meshPeerEntry is one parsed `-mesh-peers` entry.
type meshPeerEntry struct {
	// Token is the entry exactly as written, quoted in every refusal so an
	// operator can find it in their command line.
	Token string
	// ID is the lower-case roster pubkey this entry names, or "" for a
	// positional entry.
	ID string
	// Addr is the mesh listener, host:port.
	Addr string
}

// meshPeerTable resolves a cohort member to the host:port of its mesh listener.
type meshPeerTable struct {
	// entries are the entries AS WRITTEN, in flag order, for refusals and
	// diagnostics. The loopback padding is not an entry (nobody wrote it).
	entries []meshPeerEntry
	// byIdentity maps a lower-case roster pubkey to its mesh listener.
	byIdentity map[string]string
	// positional is the local-development addressing: slot i belongs to
	// participant i+1. It is POSITIONAL BY DEFINITION — the caller-chosen
	// position IS the identity here, which is why a named entry always wins
	// over it.
	positional []string
}

// defaultMeshPeers is the loopback mesh for the four validators in index order.
// It is a single-host convenience: no flag is needed to run the local
// four-validator layout, and every address in it is loopback.
func defaultMeshPeers() string {
	parts := make([]string, meshLoopbackSlots)
	for j := range meshLoopbackSlots {
		parts[j] = fmt.Sprintf("127.0.0.1:%d", httpPort(j))
	}
	return strings.Join(parts, ",")
}

// parseMeshPeers parses `-mesh-peers` into an identity-keyed address table.
//
// It REFUSES rather than drops, and every refusal names the offending token:
//
//   - an entry that is neither `<pubkey>@<host:port>` nor `<host:port>`;
//   - an identity that is not 64 hex characters (a roster pubkey);
//   - the same identity named twice (which address would win? — a refusal, not
//     a silent last-wins);
//   - an empty entry beyond the loopback defaults, where there is no default.
//
// It deliberately does NOT refuse a large list: the chain may hold a cohort of
// up to membershipMaxMembers members, and the transport must be able to address
// every one of them.
func parseMeshPeers(raw string) (*meshPeerTable, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		// No flag: the single-host loopback layout, positional by definition.
		trimmed = defaultMeshPeers()
	}
	parts := strings.Split(trimmed, ",")
	t := &meshPeerTable{byIdentity: map[string]string{}}
	seen := map[string]string{} // identity -> the entry that named it first
	named := false
	for i, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			// An empty slot keeps the single-host behaviour: the loopback
			// default for that ordinal position, so a deployed node can name
			// only the peers it differs on.
			if i >= meshLoopbackSlots {
				return nil, fmt.Errorf("-mesh-peers entry %d is empty and there is no loopback default past position %d: name an address there, or drop the entry", i+1, meshLoopbackSlots)
			}
			token = fmt.Sprintf("127.0.0.1:%d", httpPort(i))
		}
		e, err := parseMeshPeerEntry(token)
		if err != nil {
			return nil, err
		}
		if e.ID == "" {
			t.positional = append(t.positional, e.Addr)
			continue
		}
		if first, dup := seen[e.ID]; dup {
			return nil, fmt.Errorf("-mesh-peers entry %q names identity %s, which %q already named: one address per identity, or the round's destination depends on the order of the flag", e.Token, e.ID, first)
		}
		seen[e.ID] = e.Token
		named = true
		t.byIdentity[e.ID] = e.Addr
		t.entries = append(t.entries, e)
	}
	// The loopback padding is the single-host default and applies ONLY to the
	// positional-only form; a flag that names identities is taken literally.
	if !named && len(t.positional) < meshLoopbackSlots {
		for j := len(t.positional); j < meshLoopbackSlots; j++ {
			t.positional = append(t.positional, fmt.Sprintf("127.0.0.1:%d", httpPort(j)))
		}
	}
	return t, nil
}

// parseMeshPeerEntry parses one `<pubkey>@<host:port>` or `<host:port>` entry.
func parseMeshPeerEntry(token string) (meshPeerEntry, error) {
	e := meshPeerEntry{Token: token}
	id, addr := "", token
	if at := strings.Index(token, "@"); at >= 0 {
		id, addr = token[:at], token[at+1:]
		// The identity is normalised to lower case here, once, so the table
		// and the roster (which is lower-case by schema) compare equal.
		id = normaliseRosterKey(id)
		if !validLowerHex(id, 32) {
			return e, fmt.Errorf("-mesh-peers entry %q names %q, which is not a 32-byte roster pubkey in hex: write it as <roster pubkey>@<host:port>, or drop the %q and name a bare <host:port> (positional)", token, id, "@"+addr)
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return e, fmt.Errorf("-mesh-peers entry %q is not host:port: %w", token, err)
	}
	if host == "" {
		return e, fmt.Errorf("-mesh-peers entry %q names no host", token)
	}
	if port == "" {
		return e, fmt.Errorf("-mesh-peers entry %q names no port", token)
	}
	e.ID, e.Addr = id, net.JoinHostPort(host, port)
	return e, nil
}

// normaliseRosterKey is the one place a roster identity is normalised, so the
// table, the roster and the refusals all compare the same string.
func normaliseRosterKey(pubkey string) string {
	return strings.ToLower(strings.TrimSpace(pubkey))
}

// addrFor resolves the mesh address of cohort participant i+1 (0-based i).
//
// IDENTITY FIRST: the cohort member's roster pubkey is the key. This is what
// makes a set larger than four addressable and a re-indexed cohort reachable —
// the round asks "where is THIS member", not "what is at slot i".
//
// Then the positional slot, which is the single-host default.
//
// A member with no address is refused BY NAME, naming the identity: reporting
// it as "offline" (or as a bare position) is how a missing address hides inside
// a liveness fault.
func (t *meshPeerTable) addrFor(c Cohort, i int) (string, error) {
	if t != nil {
		if i >= 0 && i < len(c.Members) {
			if id := normaliseRosterKey(c.Members[i].Pubkey); id != "" {
				if addr, ok := t.byIdentity[id]; ok {
					return addr, nil
				}
			}
		}
		if i >= 0 && i < len(t.positional) {
			return t.positional[i], nil
		}
	}
	return "", noMeshAddress(c, i)
}

// noMeshAddress is the named refusal for a member the table cannot address.
//
// It names the IDENTITY (the roster pubkey), not a position, and it prints the
// exact entry the operator has to add. The word "offline" is deliberately
// absent: a reachability word hides which machine was never dialled, which is
// how a missing address survives as a "network problem" (review FIX B).
func noMeshAddress(c Cohort, i int) error {
	if i < 0 || i >= len(c.Members) {
		return fmt.Errorf("cohort %q declares %d members, so there is no participant %d to address", c.ID, len(c.Members), i+1)
	}
	return fmt.Errorf("no mesh address for cohort %q participant %d, identity %s: name it in -mesh-peers as %s@<host:port> (a member with no address cannot be reached at all, and a generic reachability failure hides that)",
		c.ID, i+1, c.Members[i].Pubkey, c.Members[i].Pubkey)
}

// addresses is every address the table holds, positional first then the named
// entries in flag order. It is what the /joins transport gate admits.
func (t *meshPeerTable) addresses() []string {
	if t == nil {
		return nil
	}
	out := append([]string{}, t.positional...)
	for _, e := range t.entries {
		out = append(out, e.Addr)
	}
	return out
}

// validateIdentities refuses, BY NAME, an entry naming an identity the committed
// chain does not hold anywhere.
//
// WHY REFUSE RATHER THAN IGNORE. An entry naming an identity that is not on any
// committed roster is a typo or a stale row. Ignored, it is invisible: the
// member the operator MEANT to address keeps having no address, and the round
// fails later as a liveness fault — which is exactly how this class of
// misconfiguration survives.
//
// WHY "ANY COMMITTED ROSTER" AND NOT ONLY THIS RELEASE'S COHORT. A chain that
// has repointed keeps releasing escrows bound to the OLD cohort, so a node is
// legitimately told the addresses of identities outside the cohort it is
// releasing under. Refusing those would turn a correct configuration into a
// refusal to sign an old escrow. The identity of THIS cohort's members is still
// checked the other way round: a member with no address is refused by name in
// addrFor.
func (t *meshPeerTable) validateIdentities(p Params) error {
	if t == nil {
		return nil
	}
	known := committedIdentities(p)
	for _, e := range t.entries {
		if known[e.ID] {
			continue
		}
		return fmt.Errorf("-mesh-peers entry %q names identity %s, which is not on any committed roster of this chain: refusing it by name rather than ignoring it (an ignored entry is a member with no address, and that is a liveness fault)",
			e.Token, e.ID)
	}
	return nil
}

// committedIdentities is every roster identity the committed chain holds: the
// chain-level roster plus every committed cohort's members. It is a pure
// function of committed Params, and the caller iterates its OWN flag order, so
// no refusal text depends on map iteration.
func committedIdentities(p Params) map[string]bool {
	known := map[string]bool{}
	for _, v := range p.Validators {
		if id := normaliseRosterKey(v.Pubkey); id != "" {
			known[id] = true
		}
	}
	for _, c := range p.Cohorts {
		for _, v := range c.Members {
			if id := normaliseRosterKey(v.Pubkey); id != "" {
				known[id] = true
			}
		}
	}
	return known
}

// meshPeersAreLoopback reports whether every named peer address is loopback.
// Dev mode is a single-host run, so a FIPS peer list there would have the
// coordinator dial an address nothing listens on.
func meshPeersAreLoopback(raw string) bool {
	peers, err := parseMeshPeers(raw)
	if err != nil {
		return false
	}
	addrs := peers.addresses()
	if len(addrs) == 0 {
		return false
	}
	for _, p := range addrs {
		host, _, err := net.SplitHostPort(p)
		if err != nil || !isLoopbackHost(host) {
			return false
		}
	}
	return true
}
