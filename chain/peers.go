package main

// peers.txt: the one writer and the reader-shaped parse.
//
// THE FORMAT IS COMETBFT'S OWN, and this file exists because a review round
// claimed (wrongly, and then withdrew it) that the list "cannot round-trip".
// It is a comma-separated list of `id@host:port` entries:
//
//	writer  : cmdInit   -> formatPersistentPeers (strings.Join(peers, ","))
//	reader  : cmdNode   -> nodeConfig(...).P2P.PersistentPeers, which CometBFT
//	          splits on "," and trims (cometbft node.go:504, splitAndTrimEmpty)
//	          before p2p.NewNetAddressString parses each entry.
//
// The live mesh is the empirical record: every validator's peers.txt held THREE
// comma-separated entries and that mesh ran to height 5419+. Do not "fix" this
// format: a semicolon, a newline separator or a JSON array would be a silent
// p2p outage, because CometBFT would see one unparseable address.
//
// Test at three or more peers (TestItem6ThreePeerListRoundTripsThroughWriterAndReader).

import (
	"fmt"
	"strings"

	"github.com/cometbft/cometbft/p2p"
)

// formatPersistentPeers is the ONE writer of a peers.txt body. cmdInit uses it;
// anything else that writes the file must too, or the formats drift.
func formatPersistentPeers(peers []string) string {
	return strings.Join(peers, ",")
}

// splitPersistentPeers applies CometBFT's split rule: split on ",", trim the
// cutset " ", skip empty entries. It is the unexported splitAndTrimEmpty call
// node.go:504 makes, reproduced here so a diagnostic and the node agree.
func splitPersistentPeers(raw string) []string {
	var out []string
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.Trim(entry, " ")
		if entry == "" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// parsePersistentPeersText parses a peers.txt body the way the node's reader
// does, and REFUSES rather than dropping a malformed entry. An empty body is
// valid: a single-validator chain has no peers.
func parsePersistentPeersText(raw string) ([]*p2p.NetAddress, error) {
	entries := splitPersistentPeers(raw)
	addrs := make([]*p2p.NetAddress, 0, len(entries))
	for i, entry := range entries {
		na, err := p2p.NewNetAddressString(entry)
		if err != nil {
			return nil, fmt.Errorf("peers.txt entry %d %q is not CometBFT's id@host:port: %w", i+1, entry, err)
		}
		addrs = append(addrs, na)
	}
	return addrs, nil
}
