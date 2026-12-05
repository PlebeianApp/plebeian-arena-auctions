package main

import (
	"strings"
	"testing"
)

// The quorum and the set size are the CHAIN's data (Params.Threshold and the
// roster), not this binary's. These tests pin the property that made a 2-of-2
// chain impossible before: pickSigners can serve any quorum, and the coordinator
// derives its numbers from committed state instead of a compiled constant.
func TestPickSignersServesAnyQuorum(t *testing.T) {
	c := func(msg string) frostCommit { return frostCommit{Message: msg} }

	// A 2-of-2: two agree, and TWO is enough — this is the case a compiled
	// three-of-four could never express.
	got, msg := pickSigners([]frostCommit{c("m"), c("m")}, 2)
	if msg != "m" || len(got) != 2 {
		t.Errorf("2-of-2: got %q with %d signers, want \"m\" with 2", msg, len(got))
	}

	// A 2-of-2 where only ONE agrees must sign nothing.
	if _, msg := pickSigners([]frostCommit{c("m"), c("x")}, 2); msg != "" {
		t.Errorf("2-of-2 with one dissent produced a message %q", msg)
	}

	// A 3-of-9: six agree, so it may take exactly three of them.
	commits := []frostCommit{c("m"), c("x"), c("m"), c("m"), c("m"), c("m"), c("y"), c("m"), c("z")}
	got, msg = pickSigners(commits, 3)
	if msg != "m" || len(got) != 3 {
		t.Errorf("3-of-9: got %q with %d signers, want \"m\" with exactly 3", msg, len(got))
	}

	// A 7-of-9: six agreeing is NOT enough. The same input must be refused when
	// the chain asks for more, which is the whole point of the quorum being data.
	if _, msg := pickSigners(commits, 7); msg != "" {
		t.Errorf("7-of-9 accepted a mere 6 agreeing validators (message %q)", msg)
	}
}

// cohortMax/cohortMin read the committed cohort's roster and threshold.
func TestCoordinatorDerivesItsSizeAndQuorum(t *testing.T) {
	pair := Cohort{
		ID:        "cohort-1",
		Threshold: 2,
		Members:   []ValidatorKey{{Pubkey: "a", Index: 1}, {Pubkey: "b", Index: 2}},
	}
	if got := cohortMax(pair); got != 2 {
		t.Errorf("cohortMax = %d, want 2 (the cohort's roster length)", got)
	}
	if m, err := cohortMin(pair); err != nil || m != 2 {
		t.Errorf("cohortMin = %d, %v; want 2, nil", m, err)
	}

	// Nine validators, seven needed.
	nine := Cohort{ID: "cohort-2", Threshold: 7, Members: make([]ValidatorKey, 9)}
	if got := cohortMax(nine); got != 9 {
		t.Errorf("cohortMax = %d, want 9", got)
	}
	if m, _ := cohortMin(nine); m != 7 {
		t.Errorf("cohortMin = %d, want 7", m)
	}
}

// A cohort that declares NO threshold must be refused, not guessed at. Inventing a
// default here would silently pick how many validators have to collude — the exact
// weakening the compiled constant existed to prevent, arriving by a different door.
func TestCoordinatorRefusesAnUndeclaredQuorum(t *testing.T) {
	_, err := cohortMin(Cohort{ID: "cohort-2", Members: make([]ValidatorKey, 4)})
	if err == nil {
		t.Fatal("a cohort with no declared threshold was accepted; the quorum was guessed")
	}
	if !strings.Contains(err.Error(), "no threshold") {
		t.Errorf("the refusal does not say what is missing: %v", err)
	}

	// And a threshold ABOVE the cohort's roster can never be met, so it must be
	// refused too.
	bad := Cohort{ID: "cohort-2", Threshold: 5, Members: make([]ValidatorKey, 4)}
	if _, err := cohortMin(bad); err == nil {
		t.Error("accepted a threshold of 5 for a roster of 4")
	}
}

// A genesis that predates the roster still resolves a size, so the fallback is a
// number rather than a panic. It survives ONLY on the chain-level legacy set: a
// real cohort never inherits it.
func TestLegacyGenesisStillResolvesASize(t *testing.T) {
	c, err := (Params{Threshold: frostLegacyMin}).releaseCohort("")
	if err != nil {
		t.Fatalf("a pre-roster genesis must still resolve: %v", err)
	}
	if got := cohortMax(c); got != frostLegacyMax {
		t.Errorf("cohortMax = %d for a rostersless genesis, want the legacy %d", got, frostLegacyMax)
	}
	if m, err := cohortMin(c); err != nil || m != frostLegacyMin {
		t.Errorf("cohortMin = %d, %v; want %d, nil", m, err, frostLegacyMin)
	}
}

// A label must exist for any index, so a refusal never indexes off the end of a
// four-element table on a larger set.
func TestValidatorLabelsWorkPastFour(t *testing.T) {
	if got := validatorLabel(0); got == "" {
		t.Error("label 0 is empty")
	}
	if got := validatorLabel(11); got != "Validator 12" {
		t.Errorf("label 11 = %q, want \"Validator 12\"", got)
	}
	if n := len(validatorNames(9)); n != 9 {
		t.Errorf("validatorNames(9) returned %d names", n)
	}
	if validatorNames(9)[8] != "Validator 9" {
		t.Errorf("last name of nine = %q", validatorNames(9)[8])
	}
}
