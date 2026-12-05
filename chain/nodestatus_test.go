package main

// FIX 3 — /status must report the CURRENT cohort's identity, not the share the
// process happened to load at startup.
//
// The signing path (/frost/commit, /frost/sign) already re-loads the share per
// cohort, so after a membership fact repoints the chain a node signs under the
// NEW cohort while /status still reported the OLD one. The runbook tells
// operators to read /status exactly when they need to know which key is in use,
// so a stale answer is worse than no answer.
//
// The chosen option is DYNAMIC: /status resolves the current cohort the same way
// the signing path does. If it cannot resolve one, it says so (identityError)
// rather than falling back to a startup value that may be stale.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const (
	statusOldGroup = "02f895167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	statusNewGroup = "03aa95167441e069fadb1965a1e2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5"
	statusMyPub    = "c73df054f7e0a4f0b0b4b9bcb21d662ceeb85f0bb687faec4a9dde51780ce7ea"
	statusPeerPub  = "52ee21cf15fff46fbda6c6d462b926d2a5f6a4e63d26ffcc948b7d18be874fad"
)

// statusRepointedParams is a chain AFTER a repoint: cohort-1 materialised at the
// old key, cohort-2 appended, and the top level naming cohort-2.
func statusRepointedParams() Params {
	members := []ValidatorKey{
		{Pubkey: statusPeerPub, Name: "v1", Index: 1},
		{Pubkey: statusMyPub, Name: "v2", Index: 2},
	}
	return Params{
		GroupKey:   statusNewGroup,
		Validators: members,
		Cohorts: []Cohort{
			{ID: legacyCohortID, GroupKey: statusOldGroup, Members: members, Threshold: 2, Max: 2},
			{ID: "cohort-2", GroupKey: statusNewGroup, Members: members, Threshold: 2, Max: 2},
		},
	}
}

func writeStatusShares(t *testing.T, home string) {
	t.Helper()
	for cohort, key := range map[string]string{
		legacyCohortID: statusOldGroup,
		"cohort-2":     statusNewGroup,
	} {
		dir := filepath.Join(home, "config", "cohorts", cohort)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
			"cohort": cohort, "group_key": key, "key_package": map[string]any{"k": cohort},
		})
	}
}

// After a repoint, the identity /status resolves must be the NEW cohort's.
func TestStatusIdentityFollowsTheRepoint(t *testing.T) {
	home := t.TempDir()
	writeStatusShares(t, home)

	cohort, fk, err := statusIdentity(statusRepointedParams(), home, statusMyPub, 1)
	if err != nil {
		t.Fatalf("statusIdentity: %v", err)
	}
	if cohort.ID != "cohort-2" {
		t.Fatalf("status reports cohort %q, want cohort-2 (the current one)", cohort.ID)
	}
	if groupKeyX(fk.GroupKey) != groupKeyX(statusNewGroup) {
		t.Fatalf("status reports group key %s, want the CURRENT cohort's %s — this is the stale startup key operators were misled by",
			shortHex(fk.GroupKey), shortHex(statusNewGroup))
	}
	if fk.Participant != 2 {
		t.Fatalf("status reports participant %d, want 2 (derived from the current cohort's roster)", fk.Participant)
	}
}

// If the current cohort's share cannot be loaded, /status must name the failure
// rather than report a startup value that may belong to another key.
func TestStatusIdentityRefusesRatherThanReportingAStaleKey(t *testing.T) {
	home := t.TempDir()
	// Only the OLD cohort's share exists: the node cannot sign for the new one.
	dir := filepath.Join(home, "config", "cohorts", legacyCohortID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
		"cohort": legacyCohortID, "group_key": statusOldGroup, "key_package": map[string]any{"k": 1},
	})

	cohort, fk, err := statusIdentity(statusRepointedParams(), home, statusMyPub, 1)
	if err == nil {
		t.Fatalf("status resolved cohort %q / group %s although the current cohort's share is absent",
			cohort.ID, shortHex(fk.GroupKey))
	}
}

// The shape /status emits is an operator contract: groupKey/frostParticipant
// present and equal to the resolved identity. This pins the mapping as well as
// the resolver, so the handler cannot keep serving a second, stale value.
func TestStatusBodyCarriesTheResolvedIdentity(t *testing.T) {
	home := t.TempDir()
	writeStatusShares(t, home)
	body := statusBody(statusRepointedParams(), home, statusMyPub, 1, map[string]any{"height": 50})

	if got, _ := body["frostCohort"].(string); got != "cohort-2" {
		t.Fatalf("frostCohort = %v, want cohort-2", body["frostCohort"])
	}
	if got, _ := body["groupKey"].(string); groupKeyX(got) != groupKeyX(statusNewGroup) {
		t.Fatalf("groupKey = %v, want %s", body["groupKey"], statusNewGroup)
	}
	if got, _ := body["frostParticipant"].(int); got != 2 {
		t.Fatalf("frostParticipant = %v, want 2", body["frostParticipant"])
	}
	// The rest of the status payload must survive unchanged.
	if got, _ := body["height"].(int); got != 50 {
		t.Fatalf("the base status fields were lost: %v", body)
	}
}

// If resolution fails, the body must SAY so and must not carry a group key that
// an operator would read as the current one.
func TestStatusBodyNamesAnUnresolvableIdentity(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "config", "cohorts", legacyCohortID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "frost_key.json"), map[string]any{
		"cohort": legacyCohortID, "group_key": statusOldGroup, "key_package": map[string]any{"k": 1},
	})
	body := statusBody(statusRepointedParams(), home, statusMyPub, 1, map[string]any{"height": 50})
	if _, ok := body["identityError"]; !ok {
		t.Fatalf("an unresolvable identity must be named, got %v", body)
	}
	if _, ok := body["groupKey"]; ok {
		t.Fatalf("status reported a groupKey it could not resolve: %v", body)
	}
	blob, _ := json.Marshal(body)
	if !json.Valid(blob) {
		t.Fatalf("status body is not JSON: %s", blob)
	}
}
