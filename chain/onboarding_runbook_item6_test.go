package main

// Item 6, acceptance 5: the runbook's sequence matches the corrected order,
// the ACL loop and the DO NOT RESTART note survive, and the operator commands
// it prints are commands that exist.
//
// Unlike the two halves above, this file COMPILES at base and FAILS at base:
// the runbook currently tells the operator there is no command and to
// hand-sign, and its step map omits the commit->repoint transition. That is
// real behavioural evidence, not a compile failure.

import (
	"os"
	"strings"
	"testing"
)

func readJoinRunbook(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../docs/RUNBOOK-join-admission.md")
	if err != nil {
		t.Fatalf("the join-admission runbook is missing: %v", err)
	}
	return string(raw)
}

// TestItem6RunbookDocumentsTheOperatorCommands: every command the operator is
// told to run must be one the binary implements. At base the runbook says
// "There is no `arena join` subcommand yet" and tells the operator to
// hand-sign, so this test fails for the right reason.
func TestItem6RunbookDocumentsTheOperatorCommands(t *testing.T) {
	doc := readJoinRunbook(t)
	for _, want := range []string{
		"arena bootstrap",
		"arena joinrequest",
		"arena joinlist",
		"arena joinpropose",
		"arena joinapprove",
		"arena joindigest",
		"arena joinsign",
		"arena joinfact",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("the runbook never names %q; the operator has no such command to run", want)
		}
	}
	// The stale advice must be gone, not merely supplemented: an operator who
	// reads "there is no subcommand" and hand-signs a content is exactly the
	// failure this item exists to remove.
	for _, stale := range []string{
		"no `arena join` subcommand yet",
		"hand-signing the content below",
	} {
		if strings.Contains(doc, stale) {
			t.Fatalf("the runbook still tells the operator %q", stale)
		}
	}
}

// TestItem6RunbookStatesTheCorrectedOrder: superseded by RULING-2026-12-06.
// The order is request -> approve -> dkg (out-of-band) -> the fact -> commit ->
// the VALIDATOR admits the committed npub (ACL) -> handshake/probe confirms ->
// repoint. Admission is AFTER the committed fact, and the old pre-open loop must
// be gone: it admitted an identity the chain had not accepted.
func TestItem6RunbookStatesTheCorrectedOrder(t *testing.T) {
	doc := readJoinRunbook(t)

	// The order line itself: every hop present, in order, in one statement.
	it := strings.Index(doc, "request → approve →")
	if it < 0 {
		t.Fatalf("the runbook does not state the order starting request → approve →")
	}
	order := doc[it:]
	if end := strings.IndexByte(order, '\n'); end > 0 {
		order = order[:end]
	}
	// The fact MUST precede the ACL hop: that is the gate.
	hops := []string{"request", "approve", "dkg", "fact", "commit", "ACL", "handshake", "repoint"}
	at := 0
	prev := ""
	for _, hop := range hops {
		next := strings.Index(strings.ToLower(order), strings.ToLower(hop))
		if next < 0 {
			t.Fatalf("the order line %q has no %q hop", order, hop)
		}
		if next < at {
			t.Fatalf("the order line %q puts %q before %q", order, hop, prev)
		}
		at = next
		prev = hop
	}

	lower := strings.ToLower(doc)
	// The ACL is admitted by the VALIDATOR after the commit, never pre-opened
	// by an operator before it. The section numbers moved; the rule did not.
	for _, want := range []string{
		"the validator",
		"after the chain",
		"no operator acl step",
		"do not pre-open",
		"committed",
	} {
		if !strings.Contains(lower, want) {
			t.Fatalf("the runbook does not state the validator-driven ACL rule (%q)", want)
		}
	}
	// The note that a failed ACL check must not be answered with a restart.
	if !strings.Contains(doc, "DO NOT RESTART") && !strings.Contains(doc, "Do not restart") {
		t.Fatalf("the runbook lost the DO NOT RESTART note")
	}
	// Commit and repoint are ONE transition, and nodes pick the cohort up with
	// no restart. Saying "commit" and "repoint" as if a second command existed
	// would send the operator looking for one.
	for _, want := range []string{"one transition", "without restart", "no restart"} {
		if !strings.Contains(lower, want) {
			t.Fatalf("the runbook does not explain commit+repoint/pickup (%q)", want)
		}
	}
	// The instruction the ruling forbids must not survive as a live step.
	if strings.Contains(lower, "sudo -n /usr/local/sbin/fips-allow-peer") {
		t.Fatalf("the runbook still tells the operator to pre-open the ACL with fips-allow-peer")
	}
}

// TestItem6RunbookSaysRoundOneIsNotChainEnforced: the relay round's only
// binding is operator discipline, and saying otherwise would let an operator
// believe the chain will stop a skipped approval.
func TestItem6RunbookSaysRoundOneIsNotChainEnforced(t *testing.T) {
	doc := readJoinRunbook(t)
	lower := strings.ToLower(doc)
	if !strings.Contains(lower, "not enforced by the chain") {
		t.Fatalf("the runbook does not say round 1 is not enforced by the chain")
	}
	if !strings.Contains(lower, "decodeTx") && !strings.Contains(lower, "decodetx") {
		t.Fatalf("the runbook does not name where the chain would have read the join kinds (decodeTx)")
	}
	if !strings.Contains(lower, "two signing rounds") || !strings.Contains(lower, "cannot") {
		t.Fatalf("the runbook does not say the relay round cannot be reused")
	}
}

// TestItem6RunbookPutsTheAppHalfBeforeTheRepoint: the app must auto-follow
// before the fact lands, because the fact's block IS the repoint. Getting this
// backwards is a bidding outage, and step 10 is out of this repo's scope but
// must still be a named gate in the runbook.
func TestItem6RunbookPutsTheAppHalfBeforeTheRepoint(t *testing.T) {
	doc := readJoinRunbook(t)
	lower := strings.ToLower(doc)
	if !strings.Contains(lower, "app half") && !strings.Contains(lower, "auto-follow") {
		t.Fatalf("the runbook does not name the app-half gate")
	}
	// The gate sentence must exist in that form: the fact's block IS the
	// repoint, so the app build must be live BEFORE it lands. A runbook that
	// says "before the repoint" only in a step-map row leaves the operator to
	// infer the ordering at the moment they run the command.
	if !strings.Contains(lower, "app half must be live before") {
		t.Fatalf("the runbook does not state that the app half must be live before the fact lands")
	}
	if !strings.Contains(lower, "gate on step 7") && !strings.Contains(lower, "gates step 7") {
		t.Fatalf("the runbook does not name the app half as a gate on step 7")
	}
}
