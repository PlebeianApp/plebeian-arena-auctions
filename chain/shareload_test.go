package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The two layouts a node may find its share in. Both must work: the single-host
// layout is what the live chain uses, and the cohort layout is what a paired
// machine has. Before this, a node whose share lived ONLY under
// config/cohorts/<cohort>/ could not start at all.
func TestShareLoadsFromEitherLayout(t *testing.T) {
	const group = "02f895167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	const myPub = "c73df054f7e0a4f0b0b4b9bcb21d662ceeb85f0bb687faec4a9dde51780ce7ea"
	params := Params{
		GroupKey: group,
		Validators: []ValidatorKey{
			{Pubkey: myPub, Index: 1},
			{Pubkey: "52ee21cf15fff46fbda6c6d462b926d2a5f6a4e63d26ffcc948b7d18be874fad", Index: 2},
		},
	}

	t.Run("legacy single-cohort file", func(t *testing.T) {
		home := t.TempDir()
		os.MkdirAll(filepath.Join(home, "config"), 0o700)
		write(t, filepath.Join(home, "config", "frost_key.json"), frostKeyFile{
			Participant: 1, KeyPackage: json.RawMessage(`{"k":1}`), GroupKey: group,
		})
		fk, src, err := loadValidatorShare(home, params, myPub, 0)
		if err != nil {
			t.Fatalf("legacy layout failed to load: %v", err)
		}
		if fk.Participant != 1 {
			t.Errorf("participant = %d, want 1", fk.Participant)
		}
		if !strings.HasSuffix(src, filepath.Join("config", "frost_key.json")) {
			t.Errorf("source = %q, want the legacy path", src)
		}
	})

	t.Run("cohort layout", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "config", "cohorts", "pair-1")
		os.MkdirAll(dir, 0o700)
		// The DKG record has NO participant field: the index is a property of the
		// roster, not of the file. It arrives here as participant 0.
		write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
			"cohort": "pair-1", "group_key": group, "key_package": map[string]any{"k": 1},
		})
		fk, src, err := loadValidatorShare(home, params, myPub, 0)
		if err != nil {
			t.Fatalf("cohort layout failed to load: %v", err)
		}
		if fk.Participant != 1 {
			t.Errorf("participant = %d, want 1 — the index must be derived from the ROSTER, not read from the file", fk.Participant)
		}
		if !strings.Contains(src, filepath.Join("cohorts", "pair-1")) {
			t.Errorf("source = %q, want the cohort path", src)
		}
	})

	t.Run("cohort index is non-positional", func(t *testing.T) {
		// This node is validator 2 in the roster but runs as -i 1 locally. The
		// roster must win: that is what makes a set extensible past four, where
		// position and identity stop agreeing.
		home := t.TempDir()
		dir := filepath.Join(home, "config", "cohorts", "pair-1")
		os.MkdirAll(dir, 0o700)
		write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
			"group_key": group, "key_package": map[string]any{"k": 1},
		})
		second := params.Validators[1].Pubkey
		fk, _, err := loadValidatorShare(home, params, second, 0) // -i 1
		if err != nil {
			t.Fatalf("failed: %v", err)
		}
		if fk.Participant != 2 {
			t.Errorf("participant = %d, want 2 (the roster index, not the local -i)", fk.Participant)
		}
	})
}

// A share for the WRONG group must be refused at startup. Accepting it means the
// node signs with keys the chain does not bind to, and the failure surfaces later
// as a rejected signature — which reads as a signing fault, not a key-selection one.
func TestShareForAnotherGroupIsRefused(t *testing.T) {
	const chainGroup = "02f895167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	const otherGroup = "03aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	params := Params{GroupKey: chainGroup}

	t.Run("legacy file", func(t *testing.T) {
		home := t.TempDir()
		os.MkdirAll(filepath.Join(home, "config"), 0o700)
		write(t, filepath.Join(home, "config", "frost_key.json"), frostKeyFile{
			Participant: 1, KeyPackage: json.RawMessage(`{}`), GroupKey: otherGroup,
		})
		if _, _, err := loadValidatorShare(home, params, "", 0); err == nil {
			t.Error("accepted a legacy share for a different group")
		}
	})

	t.Run("cohort file, no match", func(t *testing.T) {
		home := t.TempDir()
		dir := filepath.Join(home, "config", "cohorts", "solo")
		os.MkdirAll(dir, 0o700)
		write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
			"group_key": otherGroup, "key_package": map[string]any{},
		})
		_, _, err := loadValidatorShare(home, params, "", 0)
		if err == nil {
			t.Fatal("accepted a cohort share for a different group")
		}
		// The refusal must NAME what it found, or the operator has to go digging
		// to learn which cohorts exist and which group each is on.
		if !strings.Contains(err.Error(), "solo") {
			t.Errorf("refusal does not name the cohorts present: %v", err)
		}
	})
}

// The parity byte is not part of the identity an escrow binds to, so the same
// point encoded 02-prefixed and 03-prefixed is the SAME group. Comparing them as
// raw strings would invent a mismatch and refuse a working node.
func TestGroupKeyComparisonIgnoresParityByte(t *testing.T) {
	const x = "f895167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	home := t.TempDir()
	dir := filepath.Join(home, "config", "cohorts", "c1")
	os.MkdirAll(dir, 0o700)
	write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
		"group_key": "03" + x, "key_package": map[string]any{},
	})
	params := Params{
		GroupKey:   "02" + x,
		Validators: []ValidatorKey{{Pubkey: "aa", Index: 1}},
	}
	if _, _, err := loadValidatorShare(home, params, "aa", 0); err != nil {
		t.Errorf("02- and 03-prefixed encodings of one point were treated as different groups: %v", err)
	}
}

// A node that holds the chain's cohort key but is NOT in the committed roster
// must refuse: it would otherwise sign for a set it is not a member of, which is
// exactly the authority the roster is supposed to grant.
func TestCohortKeyRefusedWhenNotInRoster(t *testing.T) {
	const group = "02f895167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	home := t.TempDir()
	dir := filepath.Join(home, "config", "cohorts", "c1")
	os.MkdirAll(dir, 0o700)
	write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
		"group_key": group, "key_package": map[string]any{},
	})
	params := Params{
		GroupKey:   group,
		Validators: []ValidatorKey{{Pubkey: "someone-else", Index: 1}},
	}
	_, _, err := loadValidatorShare(home, params, "not-in-the-roster", 0)
	if err == nil {
		t.Fatal("accepted a share for a node that is not in the committed roster")
	}
	if !strings.Contains(err.Error(), "not in the committed roster") {
		t.Errorf("refusal does not explain the roster problem: %v", err)
	}
}

// The "nothing to load" case must name BOTH places it looked, or the operator is
// left guessing which of the two commands they were supposed to run.
func TestNoShareNamesBothLayouts(t *testing.T) {
	home := t.TempDir()
	_, _, err := loadValidatorShare(home, Params{GroupKey: "02aa"}, "", 0)
	if err == nil {
		t.Fatal("expected a refusal when no share exists")
	}
	for _, want := range []string{"frost_key.json", "cohorts", "arena init", "arena dkg"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal omits %q: %v", want, err)
		}
	}
}

func write(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
