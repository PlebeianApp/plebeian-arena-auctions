package main

// APPROVAL DIGEST VERSIONING (adversarial review §1 / M6, 2026-12-07).
//
// The admission digest's domain tag names the COVERAGE of the payload an
// approval authorises. `fipsNpub` joined ValidatorKey -- and therefore joined
// the digest, because membershipAdmission embeds []ValidatorKey -- while the tag
// still said `v1`, so a validator on an older binary signed a SMALLER byte set
// and its approval stopped verifying on upgraded nodes. That direction is
// fail-closed (no forgery), but it was SILENT: the operator saw only
// `membership_approval_incomplete: … did not sign this admission`, with no
// version signal, and a fact carrying a FIPS identity was simply unapprovable
// while one old binary sat in the roster.
//
// These tests pin the fix. The tag is now `v2` -- the coverage it names -- and a
// signature made over the previous coverage is REFUSED BY NAME
// (membership_approval_digest_version) instead of surfacing as an opaque
// signature mismatch, both on the chain (checkApprovals) and at the CLI's
// pre-submit check (arena joinfact). The legacy digest is NEVER an acceptance
// path.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// legacyApprovalsFor signs the fact the way a validator from BEFORE `fipsNpub`
// joined ValidatorKey did: the admission JSON with NO fipsNpub field on any
// member, hashed under the `v1` tag. The wire shape is rebuilt HERE, by hand,
// rather than with the production helper -- so the test is an INDEPENDENT
// reconstruction of the old binary's digest, and if the production code's idea
// of "the v1 coverage" were wrong, the signature would not verify and the test
// would fail.
func (f *membershipFixture) legacyApprovalsFor(t *testing.T, c *MembershipFactContent) []MembershipApproval {
	t.Helper()
	type legacyMember struct {
		Pubkey          string `json:"pubkey"`
		Name            string `json:"name"`
		Index           int    `json:"index"`
		ConsensusPubkey string `json:"consensusPubkey,omitempty"`
	}
	type legacyAdmission struct {
		Schema      string          `json:"schema"`
		CohortID    string          `json:"cohortId"`
		Members     []legacyMember  `json:"members"`
		Threshold   int             `json:"threshold"`
		Max         int             `json:"max"`
		GroupKey    string          `json:"groupKey"`
		FrostPublic json.RawMessage `json:"frostPublic"`
		RequestID   string          `json:"requestId"`
	}
	members := make([]legacyMember, len(c.Members))
	for i, m := range c.Members {
		members[i] = legacyMember{Pubkey: m.Pubkey, Name: m.Name, Index: m.Index, ConsensusPubkey: m.ConsensusPubkey}
	}
	body, err := json.Marshal(legacyAdmission{
		Schema: MembershipFactSchema, CohortID: c.CohortID, Members: members,
		Threshold: c.Threshold, Max: c.Max, GroupKey: c.GroupKey,
		FrostPublic: c.FrostPublic, RequestID: c.RequestID,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte("arena.membership.approval.v1"))
	h.Write(body)
	msg := h.Sum(nil)
	out := make([]MembershipApproval, 0, len(f.roster))
	for _, m := range f.roster {
		sk, ok := f.keys[m.Pubkey]
		if !ok {
			t.Fatalf("no key held for roster member %s", m.Pubkey)
		}
		sig, err := schnorr.Sign(sk, msg)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
	}
	return out
}

// TestFIPSMixedVersionApprovalIsRefusedByName pins review §1 / M6 on the chain.
//
// A validator on a binary from BEFORE `fipsNpub` joined ValidatorKey recomputes
// the admission digest over a SMALLER byte set and under the `v1` tag, so its
// approval does not verify here. The check must NAME the cause
// (ErrMembershipApprovalDigestVersion) so the operator re-runs the round, not
// report a bare "did not sign this admission". The legacy digest is refused,
// never accepted.
func TestFIPSMixedVersionApprovalIsRefusedByName(t *testing.T) {
	f := newMembershipFixture(t)
	c := f.defaultFactContent(t)
	// The fact commits a FIPS identity, which is what makes the coverage differ
	// between the old and current binaries.
	c.Members[1].FIPSNpub = fipsTestNPub(t)
	// The round a MIXED set of binaries produces: every approval is over the
	// pre-fipsNpub digest, exactly as an old binary computes it.
	c.Approvals = f.legacyApprovalsFor(t, &c)

	err := c.checkApprovals(f.state.Params.Roster())
	if !errors.Is(err, ErrMembershipApprovalDigestVersion) {
		t.Fatalf("a mixed-version round was not refused by name: err = %v, want ErrMembershipApprovalDigestVersion", err)
	}
	if !strings.Contains(err.Error(), "digest") {
		t.Fatalf("the refusal does not name the digest version: %v", err)
	}
}

// TestFIPSCurrentVersionApprovalIsAccepted is the other half: the versioning
// must not break an all-current round. The same fact, signed over the CURRENT
// digest, is accepted -- so the named refusal above cannot be read as "refuse
// every round".
func TestFIPSCurrentVersionApprovalIsAccepted(t *testing.T) {
	f := newMembershipFixture(t)
	c := f.defaultFactContent(t)
	c.Members[1].FIPSNpub = fipsTestNPub(t)
	c.Approvals = f.approvalsFor(t, &c, f.roster...)
	if err := c.checkApprovals(f.state.Params.Roster()); err != nil {
		t.Fatalf("an all-current round was refused: %v", err)
	}
}
