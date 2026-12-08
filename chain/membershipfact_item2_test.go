package main

// Item 2 acceptance tests: the membership fact (kind 1453), its validation and
// its inbound route.
//
// These deliberately reference the new type, parser, applier and error names,
// so the file does not compile until the fact lands: that is the "fails before
// the change" evidence for the whole item. The route tests
// (TestItem2DecodeTx*, TestItem2CheckTx*, TestItem2FinalizeBlock*) fail
// separately until decodeTx and BOTH switches are widened -- a fact that only
// decodes is still unreachable.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	abci "github.com/cometbft/cometbft/abci/types"
)

// ---------------------------------------------------------------------------
// Fixture: a LEGACY chain (Cohorts == nil) with a 2-member roster whose private
// keys the test holds, plus a second, unrelated FROST group (a real compressed
// point and a matching public key package) for the cohort the fact adds.

type membershipFixture struct {
	state    *State
	roster   []ValidatorKey
	keys     map[string]*btcec.PrivateKey
	joinerSk *btcec.PrivateKey
	joiner   string // a Nostr key in the NEW cohort but NOT in the pre-change roster
	nextKey  string // the new cohort's FROST group key (a real compressed point)
	nextPKP  json.RawMessage
	request  string // 64 lowercase hex
	anchor   int64
	hash     string
}

func newPoint(t *testing.T) string {
	t.Helper()
	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sk.PubKey().SerializeCompressed())
}

func newNostrKey(t *testing.T) (*btcec.PrivateKey, string) {
	t.Helper()
	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk, hex.EncodeToString(schnorr.SerializePubKey(sk.PubKey()))
}

// pkpFor is a structurally SOUND FROST public key package: the verifying key
// plus one verifying share per participant id 1..n, each a real compressed
// point. The chain checks the structure (the shares themselves are the
// ceremony's business), and this is the shape `arena dkg` emits, so a fixture
// package and a real one are indistinguishable to the parser.
func pkpFor(t *testing.T, groupKey string, n int) json.RawMessage {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"verifying_key":"` + groupKey + `"`)
	if n > 0 {
		b.WriteString(`,"verifying_shares":{`)
		for i := 1; i <= n; i++ {
			if i > 1 {
				b.WriteString(",")
			}
			b.WriteString(`"` + participantID(i) + `":"` + newPoint(t) + `"`)
		}
		b.WriteString("}")
	}
	b.WriteString("}")
	return json.RawMessage(b.String())
}

// participantID renders a FROST participant index the way a REAL ceremony's
// public key package keys its shares: the index as 32 bytes of big-endian hex
// (frost/src/main.rs:35-39 builds ids 1..=max, and the packages on this host
// key their shares "000…001".."000…00N"). The tests use the same encoding the
// chain's own check uses, so a test package and a real one are indistinguishable
// by shape.
func participantID(i int) string {
	return fmt.Sprintf("%064x", i)
}

func newMembershipFixture(t *testing.T) *membershipFixture {
	t.Helper()
	keys := map[string]*btcec.PrivateKey{}
	roster := make([]ValidatorKey, 0, 2)
	names := make([]string, 0, 2)
	for i := 0; i < 2; i++ {
		sk, pk := newNostrKey(t)
		keys[pk] = sk
		name := fmt.Sprintf("v%d", i+1)
		roster = append(roster, ValidatorKey{Pubkey: pk, Name: name, Index: i + 1})
		names = append(names, name)
	}
	curKey := newPoint(t)
	nextKey := newPoint(t)
	joinerSk, joiner := newNostrKey(t)
	s := newState()
	s.Params = Params{
		MintURL: "https://mint.example.test", KeysetID: "00testkeyset0001",
		Keys:           map[string]string{"1": newPoint(t)},
		GroupKey:       curKey,
		FrostPublic:    pkpFor(t, curKey, 2),
		ValidatorNames: names, MinWindowSec: 60, MaxWindowSec: 900,
		SettlementSafetySec: 900, BidToConsensusLatencySec: 15,
		MinDurationSec: 20, MaxDurationSec: 259200, MaxProofs: 64,
		Threshold: 2, Validators: roster,
	}
	if s.Params.Cohorts != nil {
		t.Fatal("the fixture must start in the LEGACY state (Cohorts == nil)")
	}
	return &membershipFixture{
		state: s, roster: roster, keys: keys, joinerSk: joinerSk, joiner: joiner,
		nextKey: nextKey, nextPKP: pkpFor(t, nextKey, 2),
		request: strings.Repeat("7e", 32), anchor: 5, hash: strings.Repeat("ab", 32),
	}
}

// approvalsFor signs ONE approval from each named member over the fact's
// ADMISSION DIGEST -- the message the chain binds an approval to (review
// FIX 1). It is deliberately the SINGLE place the tests obtain that rule, so
// the rule cannot drift between the fixture and the applier.
//
// It used to sign the raw request id, which was the bug's signature in the
// test: the request id is a free field the submitter chooses, so one approval
// round then authorised any cohort.
func (f *membershipFixture) approvalsFor(t *testing.T, c *MembershipFactContent, members ...ValidatorKey) []MembershipApproval {
	t.Helper()
	msg, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]MembershipApproval, 0, len(members))
	for _, m := range members {
		sk, ok := f.keys[m.Pubkey]
		if !ok && m.Pubkey == f.joiner {
			sk = f.joinerSk
		}
		if sk == nil {
			t.Fatalf("no key held for %s", m.Pubkey)
		}
		sig, err := schnorr.Sign(sk, msg)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
	}
	return out
}

// approvals builds one approval from each named roster member over the
// fixture's fact content.
func (f *membershipFixture) approvals(t *testing.T, members ...ValidatorKey) []MembershipApproval {
	t.Helper()
	return f.approvalsFor(t, &MembershipFactContent{RequestID: f.request}, members...)
}

// defaultFactContent is a VALID fact: a second cohort of two members (the
// current validator plus the joiner), threshold 2, a new group key with a
// matching package, and one approval from every pre-change roster member.
func (f *membershipFixture) defaultFactContent(t *testing.T) MembershipFactContent {
	t.Helper()
	c := MembershipFactContent{
		Schema:      MembershipFactSchema,
		CohortID:    "cohort-2",
		Members:     []ValidatorKey{{Pubkey: f.roster[0].Pubkey, Name: "v1", Index: 1}, {Pubkey: f.joiner, Name: "v3", Index: 2}},
		Threshold:   2,
		Max:         2,
		GroupKey:    f.nextKey,
		FrostPublic: f.nextPKP,
		RequestID:   f.request,
		Height:      f.anchor,
		BlockHash:   f.hash,
	}
	c.Approvals = f.approvalsFor(t, &c, f.roster...)
	return c
}

// factWith builds the fact signed by signer, with mutate applied to the content.
func (f *membershipFixture) factWith(t *testing.T, signer *btcec.PrivateKey, mutate func(c *MembershipFactContent)) (*Event, MembershipFactContent) {
	t.Helper()
	c := f.defaultFactContent(t)
	if mutate != nil {
		mutate(&c)
	}
	ev, err := BuildMembershipFactEvent(signer, c, tNow)
	if err != nil {
		t.Fatalf("build membership fact: %v", err)
	}
	return ev, c
}

func (f *membershipFixture) fact(t *testing.T, mutate func(c *MembershipFactContent)) (*Event, MembershipFactContent) {
	t.Helper()
	return f.factWith(t, f.keys[f.roster[0].Pubkey], mutate)
}

// env is the delivery gate's environment: the anchor is the PARENT of the block
// being finalised (`height == current-1`), which is the only anchor rule the
// applier has (spec §7.5). The env carries no node-local input at all.
func (f *membershipFixture) env() membershipEnv {
	return membershipEnv{Height: f.anchor + 1, Resolve: true}
}

// lookup resolves exactly the fixture's anchor height.
func (f *membershipFixture) lookup() BlockHashLookup {
	return func(height int64) (string, error) {
		if height != f.anchor {
			return "", fmt.Errorf("%w: no block metadata at height %d", ErrFactUnanchored, height)
		}
		return f.hash, nil
	}
}

// defaultSeam is the value factcheck.go declares for the one anchor seam: no
// transport is wired, so nothing can be bound.
func defaultSeam() BlockHashLookup {
	return func(int64) (string, error) { return "", ErrAnchorLookupUnavailable }
}

// withSeam installs the anchor lookup for the duration of one test.
func withSeam(t *testing.T, lookup BlockHashLookup) {
	t.Helper()
	prev := blockHashLookup
	blockHashLookup = lookup
	t.Cleanup(func() { blockHashLookup = prev })
}

// ---------------------------------------------------------------------------
// The nine refusals: each by name, each leaving Params byte-identical.

type refusalCase struct {
	name  string
	want  error
	build func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup)
}

func item2RefusalCases() []refusalCase {
	return []refusalCase{
		{
			name: "1 signer not in the pre-change roster (but IS in the new cohort)",
			want: ErrMembershipNotRoster,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				// Signed by the JOINER: it is a member of the cohort the fact
				// creates, and is absent from the pre-change roster. This is
				// the case the handover names as most likely to be coded wrong.
				ev, _ := f.factWith(t, f.joinerSk, nil)
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "2a no anchor: a zero height",
			want: ErrFactUnanchored,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Height = 0 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "2a no anchor: an empty block hash",
			want: ErrFactUnanchored,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.BlockHash = "" })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "2b the anchor tag does not name the content's block",
			want: ErrFactAnchorMismatch,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				// Built by hand so the tag and the content disagree.
				c := f.defaultFactContent(t)
				body, err := json.Marshal(c)
				if err != nil {
					t.Fatal(err)
				}
				ev, err := SignEvent(f.keys[f.roster[0].Pubkey], KindMembership, string(body), [][]string{
					{"d", c.CohortID},
					{"height", fmt.Sprintf("%d", c.Height)},
					{"hash", strings.Repeat("cd", 32)}, // NOT the content's hash
					{"p", f.roster[0].Pubkey},
				}, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "2b the lookup returns a different block hash",
			want: ErrFactAnchorMismatch,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, nil)
				lookup := func(height int64) (string, error) { return strings.Repeat("ef", 32), nil }
				return f.state, ev, f.env(), lookup
			},
		},
		{
			name: "2c no lookup is wired: ErrAnchorLookupUnavailable, never unanchored",
			want: ErrAnchorLookupUnavailable,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, nil)
				return f.state, ev, f.env(), defaultSeam()
			},
		},
		{
			name: "3 the cohort id already exists",
			want: ErrMembershipDuplicateCohort,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				f.state.Params.Cohorts = []Cohort{{
					ID: "cohort-2", Members: f.roster, Threshold: 2, Max: 2,
					GroupKey: newPoint(t), FrostPublic: pkpFor(t, newPoint(t), 2), CreatedH: 1,
				}}
				ev, _ := f.fact(t, nil)
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "3 the reserved legacy id cohort-1 (before materialisation)",
			want: ErrMembershipDuplicateCohort,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.CohortID = legacyCohortID
					// The id is part of the admission digest, so the approvals are
					// re-made over it: the refusal under test is the state check,
					// not the approval binding.
					c.Approvals = f.approvalsFor(t, c, f.roster...)
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "4 the group key collides with an existing cohort",
			want: ErrMembershipKeyCollision,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				f.state.Params.Cohorts = []Cohort{{
					ID: "cohort-7", Members: f.roster, Threshold: 2, Max: 2,
					GroupKey: f.nextKey, FrostPublic: pkpFor(t, f.nextKey, 2), CreatedH: 1,
				}}
				ev, _ := f.fact(t, nil)
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "4 the group key collides with the legacy top-level key (x-only)",
			want: ErrMembershipKeyCollision,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				// The 03 form of the SAME point: the parity byte is not part of
				// the identity, so this must collide. The mutation changes the
				// admission, so the approvals are re-made over it -- otherwise
				// the digest would refuse this before the collision is reached
				// and the case would no longer test what it names.
				legacy := f.state.Params.GroupKey
				flipped := "03" + legacy[2:]
				if legacy[:2] == "03" {
					flipped = "02" + legacy[2:]
				}
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.GroupKey = flipped
					c.FrostPublic = pkpFor(t, flipped, 2)
					c.Approvals = f.approvalsFor(t, c, f.roster...)
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "5 threshold below the FROST floor",
			want: ErrMembershipBadThreshold,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Threshold = 1 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "5 threshold above the member count (committed but never signable)",
			want: ErrMembershipBadThreshold,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Threshold = 3 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "5 max above the FROST ceiling",
			want: ErrMembershipBadThreshold,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Max = 17 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "5 max does not equal the member count",
			want: ErrMembershipBadThreshold,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Max = 3 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// A "gap" (say indices 1,3 with Max 3) cannot be constructed while
			// Max == len(Members) and every index must lie in 1..Max without
			// duplicates -- those three rules TOGETHER are what forces a dense
			// permutation, so the case that reaches this code path is the range
			// check. The name says what it actually exercises.
			name: "6 an index above Max breaks the dense 1..Max range",
			want: ErrMembershipBadMember,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Members[1].Index = 3 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "6 duplicate index",
			want: ErrMembershipBadMember,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Members[1].Index = 1 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "6 index below 1",
			want: ErrMembershipBadMember,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Members[0].Index = 0 })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "7 member pubkey is not 64 lowercase hex",
			want: ErrMembershipBadMember,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Members[1].Pubkey = strings.ToUpper(f.joiner) })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "7 duplicate member pubkey",
			want: ErrMembershipBadMember,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Members[1].Pubkey = c.Members[0].Pubkey })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "8 the approval set is incomplete (one member short)",
			want: ErrMembershipApprovalIncomplete,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Approvals = c.Approvals[:1] })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "8 a duplicate approval leaves a member unrepresented",
			want: ErrMembershipApprovalIncomplete,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Approvals[1] = c.Approvals[0] })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "8 an approval signature that does not verify",
			want: ErrMembershipApprovalIncomplete,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					// A valid signature by the RIGHT member, over a DIFFERENT
					// message than the admission digest: the set is not over
					// this admission.
					other, _ := hex.DecodeString(strings.Repeat("11", 32))
					sig, err := schnorr.Sign(f.keys[f.roster[1].Pubkey], other)
					if err != nil {
						t.Fatal(err)
					}
					c.Approvals[1] = MembershipApproval{Pubkey: f.roster[1].Pubkey, Sig: hex.EncodeToString(sig.Serialize())}
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "8 an approval from someone outside the roster",
			want: ErrMembershipApprovalIncomplete,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					// A valid signature (over the right digest) from a key that
					// is not in the pre-change roster -- the joiner.
					digest, err := c.admissionDigest()
					if err != nil {
						t.Fatal(err)
					}
					sig, err := schnorr.Sign(f.joinerSk, digest)
					if err != nil {
						t.Fatal(err)
					}
					c.Approvals[0] = MembershipApproval{Pubkey: f.joiner, Sig: hex.EncodeToString(sig.Serialize())}
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "9 the package's verifying key is not the claimed group key",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.FrostPublic = pkpFor(t, newPoint(t), 2) })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "9 no public key package at all",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.FrostPublic = nil })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "9 a package with no verifying key",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.FrostPublic = json.RawMessage(`{"verifying_shares":{}}`) })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// FIX 4 (a): the package is checked on verifying_key ALONE today, so a
			// package with no verifying_shares is committed and can never aggregate.
			name: "9 the package carries no verifying shares at all",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.FrostPublic = json.RawMessage(fmt.Sprintf(`{"verifying_key":%q}`, c.GroupKey))
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// One member short: two members, one share.
			name: "9 the package has fewer shares than members",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.FrostPublic = json.RawMessage(fmt.Sprintf(`{"verifying_key":%q,"verifying_shares":{%q:%q}}`,
						c.GroupKey, participantID(1), newPoint(t)))
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// The reviewer's probe: the shares are present and are real points, but
			// they are keyed by something that is not the cohort's participant ids.
			name: "9 the package's shares are keyed by foreign participant ids",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.FrostPublic = json.RawMessage(fmt.Sprintf(`{"verifying_key":%q,"verifying_shares":{"1":%q,"2":%q}}`,
						c.GroupKey, newPoint(t), newPoint(t)))
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "9 a verifying share is not a compressed point",
			want: ErrMembershipBadPublicKeyPackage,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.FrostPublic = json.RawMessage(fmt.Sprintf(`{"verifying_key":%q,"verifying_shares":{%q:"zz"}}`,
						c.GroupKey, participantID(1)))
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// FIX 3: groupKeyX (frost.go:190-196) strips the first two bytes of any
			// 66-char string, so a parity byte no encoder produces (0xff) was
			// committed as the chain's group key. The package's verifying key is a
			// REAL point with the same x, so the x-only comparison passed.
			name: "the group key is not a compressed point (parity byte 0xff)",
			want: ErrMembershipBadSchema,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				real := newPoint(t)
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.GroupKey = "ff" + real[2:]
					c.FrostPublic = pkpFor(t, real, 2)
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "the group key is not hex at all",
			want: ErrMembershipBadSchema,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				real := newPoint(t)
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.GroupKey = "zz" + real[2:]
					c.FrostPublic = pkpFor(t, real, 2)
				})
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// Coverage: the anchor TAGS are missing entirely (membershipfact.go:181).
			name: "2a the fact carries no height/hash tag",
			want: ErrFactUnanchored,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				c := f.defaultFactContent(t)
				body, err := json.Marshal(c)
				if err != nil {
					t.Fatal(err)
				}
				ev, err := SignEvent(f.keys[f.roster[0].Pubkey], KindMembership, string(body), [][]string{
					{"d", c.CohortID}, {"p", f.roster[0].Pubkey},
				}, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// Coverage: a block hash that is the wrong length/charset (:205).
			name: "2a the block hash is not 64 lowercase hex",
			want: ErrFactUnanchored,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.BlockHash = strings.Repeat("zz", 32) })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// Coverage: a request id that is not 64 lowercase hex (:208).
			name: "the request id is not 64 lowercase hex",
			want: ErrMembershipBadSchema,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.RequestID = "not-64-hex" })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// Coverage: no cohort named at all (:168).
			name: "the fact names no cohort",
			want: ErrMembershipBadSchema,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.CohortID = "" })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			// Coverage: the p tag names a key that did not sign the fact (:187).
			name: "the p tag names a different validator than the signer",
			want: ErrMembershipBadSchema,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				c := f.defaultFactContent(t)
				body, err := json.Marshal(c)
				if err != nil {
					t.Fatal(err)
				}
				ev, err := SignEvent(f.keys[f.roster[0].Pubkey], KindMembership, string(body), [][]string{
					{"d", c.CohortID},
					{"height", fmt.Sprintf("%d", c.Height)},
					{"hash", c.BlockHash},
					{"p", f.roster[1].Pubkey}, // NOT the signer
				}, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return f.state, ev, f.env(), f.lookup()
			},
		},
	}
}

// TestItem2EveryRefusalByName drives every refusal through the REAL applier and
// asserts (a) the named error and (b) that a refused fact leaves Params
// byte-identical -- validate-before-mutate, which a partial mutation on a Code 2
// rejection would break consensus-wide.
func TestItem2EveryRefusalByName(t *testing.T) {
	cases := item2RefusalCases()
	if len(cases) < 9 {
		t.Fatalf("expected at least the nine refusals, got %d", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture(t)
			st, ev, env, lookup := tc.build(t, f)
			withSeam(t, lookup)

			before := st.canonical()
			beforeParams, err := json.Marshal(st.Params)
			if err != nil {
				t.Fatal(err)
			}
			got := st.applyMembershipFact(ev, env)
			if !errors.Is(got, tc.want) {
				t.Fatalf("refusal = %v, want %v", got, tc.want)
			}
			if after := st.canonical(); !bytes.Equal(before, after) {
				t.Fatalf("a refused fact mutated the state:\n before %s\n after  %s", before, after)
			}
			afterParams, err := json.Marshal(st.Params)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(beforeParams, afterParams) {
				t.Fatalf("a refused fact mutated Params:\n before %s\n after  %s", beforeParams, afterParams)
			}
		})
	}
}

// TestItem2ApprovalsBindToTheAdmittedPayload reproduces the review's probe for
// the AUTHORIZATION BREAK: one GENUINE approval round -- the same signatures,
// the same request id -- attached to a payload whose cohort id, members and
// group key were never approved. The approvals are an authorisation of the
// admission, so the fact must be REFUSED, and the chain's committed top-level
// GroupKey must not become the attacker's key.
//
// This test FAILS before the fix: with the approvals verified over the free
// request id alone, the attack payload is ACCEPTED (err=<nil>) and the top-level
// key is repointed at it.
func TestItem2ApprovalsBindToTheAdmittedPayload(t *testing.T) {
	f := newMembershipFixture(t)
	genuine := f.defaultFactContent(t)
	if len(genuine.Approvals) != len(f.roster) {
		t.Fatalf("the fixture must start from a COMPLETE approval round: %d approvals for %d roster members",
			len(genuine.Approvals), len(f.roster))
	}
	oldKey := f.state.Params.GroupKey

	// The attacker's payload: a whole cohort the approvals never covered, with
	// the SAME request id and the SAME signatures attached.
	attackerKey := newPoint(t)
	_, attackerMember := newNostrKey(t)
	attack := genuine
	attack.CohortID = "cohort-attacker"
	attack.GroupKey = attackerKey
	attack.FrostPublic = pkpFor(t, attackerKey, 2)
	attack.Members = []ValidatorKey{
		{Pubkey: f.joiner, Name: "a1", Index: 1},
		{Pubkey: attackerMember, Name: "a2", Index: 2},
	}
	// Approvals and request id are the genuine ones, untouched.
	ev, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], attack, tNow)
	if err != nil {
		t.Fatalf("build the attack fact: %v", err)
	}
	withSeam(t, f.lookup())

	before := f.state.canonical()
	got := f.state.applyMembershipFact(ev, f.env())
	if !errors.Is(got, ErrMembershipApprovalIncomplete) {
		t.Fatalf("one approval round must not authorise a payload it never approved: err = %v, want %v",
			got, ErrMembershipApprovalIncomplete)
	}
	if after := f.state.canonical(); !bytes.Equal(before, after) {
		t.Fatalf("a refused fact mutated the state:\n before %s\n after  %s", before, after)
	}
	if groupKeyX(f.state.Params.GroupKey) == groupKeyX(attackerKey) {
		t.Fatalf("the chain's top-level GroupKey became the attacker's key: %s", f.state.Params.GroupKey)
	}
	if groupKeyX(f.state.Params.GroupKey) != groupKeyX(oldKey) {
		t.Fatalf("the top-level key moved on a refused fact: %s", f.state.Params.GroupKey)
	}

	// The same approvals DO still authorise the payload they were made for: the
	// binding is to the admission, not a blanket refusal of the round.
	f2 := newMembershipFixture(t)
	ev2, _ := f2.fact(t, nil)
	withSeam(t, f2.lookup())
	if err := f2.state.applyMembershipFact(ev2, f2.env()); err != nil {
		t.Fatalf("the genuine payload must still apply, got %v", err)
	}
}

// TestItem2AdmissionDigestCoversTheAdmission pins WHAT an approval signs: every
// field of the fact's PAYLOAD -- and nothing else. If any of the covered fields
// ever stopped changing the digest, that field would be unauthenticated again,
// which is the whole defect FIX 1 closes.
//
// The two fields that are NOT covered are pinned just as hard, in the opposite
// direction: height and blockHash must leave the digest unchanged, because a
// block-bound approval round could never complete before the anchor went stale
// (spec §7.5).
func TestItem2AdmissionDigestCoversTheAdmission(t *testing.T) {
	f := newMembershipFixture(t)
	base := f.defaultFactContent(t)
	baseDigest, err := base.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if len(baseDigest) != 32 {
		t.Fatalf("the admission digest must be 32 bytes, got %d", len(baseDigest))
	}
	again, err := base.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baseDigest, again) {
		t.Fatal("the admission digest is not deterministic")
	}

	// The approvals are excluded BY DEFINITION (they are what signs it).
	noApprovals := base
	noApprovals.Approvals = nil
	if d, err := noApprovals.admissionDigest(); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(d, baseDigest) {
		t.Fatal("the approval set itself must not change the digest it is made over")
	}

	// schema is a constant of the wire format, normalised before hashing: the
	// parser refuses any other value before a digest is ever checked, so a
	// caller's Schema field -- blank, or even wrong -- must not change the
	// digest a validator signs. (Leaving it raw is what made the binary test
	// fail with "did not sign this admission".)
	blankSchema := base
	blankSchema.Schema = ""
	if d, err := blankSchema.admissionDigest(); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(d, baseDigest) {
		t.Fatal("the digest must not depend on the caller's Schema field: the builder fills it in on commit")
	}
	otherSchema := base
	otherSchema.Schema = "arena.membership.v2"
	if d, err := otherSchema.admissionDigest(); err != nil {
		t.Fatal(err)
	} else if !bytes.Equal(d, baseDigest) {
		t.Fatal("schema is normalised to the one value the parser accepts, so it cannot vary the digest")
	}

	cases := []struct {
		name   string
		mutate func(cx *MembershipFactContent)
	}{
		{"cohortId", func(cx *MembershipFactContent) { cx.CohortID = "cohort-9" }},
		{"a member's pubkey", func(cx *MembershipFactContent) { cx.Members[1].Pubkey = strings.Repeat("12", 32) }},
		{"a member's name", func(cx *MembershipFactContent) { cx.Members[0].Name = "someone else" }},
		{"a member's index", func(cx *MembershipFactContent) { cx.Members[1].Index = 1; cx.Members[0].Index = 2 }},
		{"the member order", func(cx *MembershipFactContent) { cx.Members[0], cx.Members[1] = cx.Members[1], cx.Members[0] }},
		{"threshold", func(cx *MembershipFactContent) { cx.Threshold = 1 }},
		{"max", func(cx *MembershipFactContent) { cx.Max = 3 }},
		{"groupKey", func(cx *MembershipFactContent) { cx.GroupKey = newPoint(t) }},
		{"frostPublic", func(cx *MembershipFactContent) { cx.FrostPublic = pkpFor(t, cx.GroupKey, 3) }},
		{"requestId", func(cx *MembershipFactContent) { cx.RequestID = strings.Repeat("00", 32) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Members = append([]ValidatorKey(nil), base.Members...) // do not share backing arrays
			tc.mutate(&c)
			got, err := c.admissionDigest()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(got, baseDigest) {
				t.Fatalf("changing %s left the admission digest unchanged: that field would not be authorised", tc.name)
			}
		})
	}

	// THE ANCHOR IS DELIBERATELY *NOT* COVERED (spec §7.5, settled 2026-12-05).
	// The approval round is manual and off-chain -- minutes or days -- so a
	// digest that covered height/blockHash would freeze the anchor at signing
	// time and force the fact into the block immediately after that anchor.
	// Under the parent rule that block is long past by the time humans finish,
	// so the pair as first specified was impossible: the anchor must be the
	// SUBMITTER's choice at submission time. On 6b10c67 these two cases fail --
	// height and blockHash were covered, so moving the anchor invalidated every
	// signature.
	excluded := []struct {
		name   string
		mutate func(cx *MembershipFactContent)
	}{
		{"height", func(cx *MembershipFactContent) { cx.Height++ }},
		{"height, moved up to a far later block", func(cx *MembershipFactContent) { cx.Height += 10000 }},
		{"blockHash", func(cx *MembershipFactContent) { cx.BlockHash = strings.Repeat("cd", 32) }},
	}
	for _, tc := range excluded {
		t.Run("the anchor is not covered: "+tc.name, func(t *testing.T) {
			c := base
			c.Members = append([]ValidatorKey(nil), base.Members...) // do not share backing arrays
			tc.mutate(&c)
			got, err := c.admissionDigest()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, baseDigest) {
				t.Fatalf("changing %s changed the admission digest: the approval round would be bound to a block and could never land", tc.name)
			}
		})
	}
}

// TestItem2SecondFactOnARepointedChain closes the coverage gap the reviewer
// named: a SECOND fact against a chain that has already materialised and
// repointed. Every state-dependent refusal is re-evaluated against the NEW
// pre-change state, and none of them may panic.
func TestItem2SecondFactOnARepointedChain(t *testing.T) {
	f := newMembershipFixture(t)
	ev, c := f.fact(t, nil)
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("the first fact must apply, got %v", err)
	}
	// The new pre-change roster is the cohort just added: v1 and the joiner.
	newRoster := f.state.Params.Roster()
	if len(newRoster) != 2 {
		t.Fatalf("the repointed roster must be the new cohort's two members, got %d", len(newRoster))
	}

	// (1) a SECOND, VALID fact applies -- a third cohort, approved by the NEW
	// pre-change roster, and the chain moves again.
	approveBy := func(t *testing.T, content MembershipFactContent, members ...ValidatorKey) []MembershipApproval {
		t.Helper()
		return f.approvalsFor(t, &content, members...)
	}
	thirdKey := newPoint(t)
	thirdSk, thirdPub := newNostrKey(t)
	f.keys[f.joiner] = f.joinerSk
	f.keys[thirdPub] = thirdSk
	joiner := ValidatorKey{Pubkey: f.joiner, Name: "v3", Index: 1}
	third := ValidatorKey{Pubkey: thirdPub, Name: "v4", Index: 2}
	v1 := ValidatorKey{Pubkey: c.Members[0].Pubkey, Name: "v1", Index: 1}
	second := MembershipFactContent{
		Schema: MembershipFactSchema, CohortID: "cohort-3",
		Members:   []ValidatorKey{joiner, third},
		Threshold: 2, Max: 2, GroupKey: thirdKey, FrostPublic: pkpFor(t, thirdKey, 2),
		RequestID: strings.Repeat("3c", 32), Height: f.anchor, BlockHash: f.hash,
	}
	second.Approvals = approveBy(t, second, joiner, v1)
	ev2, err := BuildMembershipFactEvent(f.keys[c.Members[0].Pubkey], second, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.state.applyMembershipFact(ev2, f.env()); err != nil {
		t.Fatalf("a second valid fact must apply against the repointed chain, got %v", err)
	}
	if len(f.state.Params.Cohorts) != 3 {
		t.Fatalf("want three cohorts, got %d: %+v", len(f.state.Params.Cohorts), f.state.Params.Cohorts)
	}
	if groupKeyX(f.state.Params.GroupKey) != groupKeyX(thirdKey) {
		t.Fatalf("the top-level key was not repointed again: %s", f.state.Params.GroupKey)
	}

	// (2) re-using the cohort id just committed -> a named refusal.
	dup := second
	dup.CohortID = c.CohortID
	dup.GroupKey = newPoint(t)
	dup.FrostPublic = pkpFor(t, dup.GroupKey, 2)
	dup.RequestID = strings.Repeat("4d", 32)
	dup.Approvals = approveBy(t, dup, joiner, third)
	ev3, err := BuildMembershipFactEvent(f.keys[f.state.Params.Validators[0].Pubkey], dup, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.state.applyMembershipFact(ev3, f.env()); !errors.Is(err, ErrMembershipDuplicateCohort) {
		t.Fatalf("a second fact re-using a committed cohort id = %v, want %v", err, ErrMembershipDuplicateCohort)
	}

	// (3) re-using the key the chain is now ON, compared x-only -> a named refusal.
	collide := dup
	collide.CohortID = "cohort-4"
	collide.GroupKey = "02" + groupKeyX(f.state.Params.GroupKey)
	collide.FrostPublic = pkpFor(t, collide.GroupKey, 2)
	collide.RequestID = strings.Repeat("5e", 32)
	collide.Approvals = approveBy(t, collide, joiner, third)
	ev4, err := BuildMembershipFactEvent(f.keys[f.state.Params.Validators[0].Pubkey], collide, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.state.applyMembershipFact(ev4, f.env()); !errors.Is(err, ErrMembershipKeyCollision) {
		t.Fatalf("a second fact re-using the current key = %v, want %v", err, ErrMembershipKeyCollision)
	}

	// (4) approvals from the SUPERSEDED roster no longer complete anything.
	stale := dup
	stale.CohortID = "cohort-5"
	stale.GroupKey = newPoint(t)
	stale.FrostPublic = pkpFor(t, stale.GroupKey, 2)
	stale.RequestID = strings.Repeat("6f", 32)
	stale.Approvals = f.approvalsFor(t, &stale, f.roster...) // the PRE-fact roster, now superseded
	ev5, err := BuildMembershipFactEvent(f.keys[f.state.Params.Validators[0].Pubkey], stale, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.state.applyMembershipFact(ev5, f.env()); !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("approvals from a superseded roster = %v, want %v", err, ErrMembershipApprovalIncomplete)
	}
	if len(f.state.Params.Cohorts) != 3 {
		t.Fatalf("a refused second fact moved the state: %+v", f.state.Params.Cohorts)
	}
}

// TestItem2AnchorLookupUnavailableIsNotUnanchored: the seam being unset must
// never be reported as a bad fact -- that is the operational failure the seam
// exists to make visible.
func TestItem2AnchorLookupUnavailableIsNotUnanchored(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil)
	withSeam(t, defaultSeam())
	err := f.state.applyMembershipFact(ev, f.env())
	if !errors.Is(err, ErrAnchorLookupUnavailable) {
		t.Fatalf("want ErrAnchorLookupUnavailable, got %v", err)
	}
	if errors.Is(err, ErrFactUnanchored) {
		t.Fatalf("an unwired seam must not be reported as unanchored: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 1: a valid fact is applied, and materialises the PRE-CHANGE set
// first, then appends the new cohort and repoints the top-level fields.

func TestItem2ValidFactMaterialisesThenRepoints(t *testing.T) {
	f := newMembershipFixture(t)
	oldKey := f.state.Params.GroupKey
	ev, c := f.fact(t, nil)
	withSeam(t, f.lookup())

	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("a valid fact must apply, got %v", err)
	}
	p := f.state.Params

	// 1. the pre-change set is a durable entry, under the §7.1 id, with the
	// PRE-change key and members and CreatedH = the fact's anchor.
	if len(p.Cohorts) != 2 {
		t.Fatalf("want the materialised legacy entry plus the new cohort, got %d entries: %+v", len(p.Cohorts), p.Cohorts)
	}
	legacy := p.Cohorts[0]
	if legacy.ID != legacyCohortID {
		t.Fatalf("first entry id = %q, want %q", legacy.ID, legacyCohortID)
	}
	if groupKeyX(legacy.GroupKey) != groupKeyX(oldKey) {
		t.Fatalf("materialised entry carries %s, want the pre-change key %s", legacy.GroupKey, oldKey)
	}
	if legacy.Max != len(f.roster) || legacy.Threshold != 2 || legacy.CreatedH != f.anchor {
		t.Fatalf("materialised entry wrong: %+v", legacy)
	}
	for i := range legacy.Members {
		if legacy.Members[i] != f.roster[i] {
			t.Fatalf("materialised member %d = %+v, want %+v", i, legacy.Members[i], f.roster[i])
		}
	}

	// 2. the new cohort is appended, from the FACT's package, Max = len(Members).
	added := p.Cohorts[1]
	if added.ID != c.CohortID {
		t.Fatalf("new cohort id = %q, want %q", added.ID, c.CohortID)
	}
	if groupKeyX(added.GroupKey) != groupKeyX(f.nextKey) {
		t.Fatalf("new cohort key = %s, want %s", added.GroupKey, f.nextKey)
	}
	if !bytes.Equal(added.FrostPublic, f.nextPKP) {
		t.Fatalf("the new cohort must carry the fact's public key package: %s", added.FrostPublic)
	}
	if added.Max != len(c.Members) || added.Threshold != c.Threshold || added.CreatedH != f.anchor {
		t.Fatalf("new cohort wrong: %+v", added)
	}
	if len(added.Members) != 2 || added.Members[0].Index != 1 || added.Members[1].Index != 2 {
		t.Fatalf("new cohort members must be the fact's, ordered by index: %+v", added.Members)
	}
	if added.Members[1].Pubkey != f.joiner {
		t.Fatalf("the joiner is missing from the new cohort: %+v", added.Members)
	}

	// 3. the top-level fields are repointed at the new cohort.
	if groupKeyX(p.GroupKey) != groupKeyX(f.nextKey) {
		t.Fatalf("top-level GroupKey = %s, want the new cohort's %s", p.GroupKey, f.nextKey)
	}
	if !bytes.Equal(p.FrostPublic, f.nextPKP) {
		t.Fatalf("top-level FrostPublic was not repointed: %s", p.FrostPublic)
	}
	if p.Threshold != c.Threshold {
		t.Fatalf("top-level Threshold = %d, want %d", p.Threshold, c.Threshold)
	}
	if len(p.Validators) != len(c.Members) || len(p.ValidatorNames) != len(c.Members) {
		t.Fatalf("top-level roster was not repointed: %+v names=%v", p.Validators, p.ValidatorNames)
	}
	for i := range c.Members {
		if p.Validators[i].Pubkey != added.Members[i].Pubkey {
			t.Fatalf("top-level Validators[%d] = %+v, want %+v", i, p.Validators[i], added.Members[i])
		}
		if p.ValidatorNames[i] != added.Members[i].Name {
			t.Fatalf("top-level ValidatorNames[%d] = %q, want %q", i, p.ValidatorNames[i], added.Members[i].Name)
		}
	}

	// 4. a bid admitted BEFORE the fact still resolves -- under the LEGACY
	// entry, by its own committed key, never by the repointed top level.
	pre := fixtureBidWithPubkeysTag(oldKey)
	got, err := p.ResolveBidCohort("", pre.Proofs)
	if err != nil {
		t.Fatalf("a pre-fact bid must still resolve after the repoint, got %v", err)
	}
	if got.ID != legacyCohortID || groupKeyX(got.GroupKey) != groupKeyX(oldKey) {
		t.Fatalf("a pre-fact bid resolved to %+v, want the materialised legacy cohort", got)
	}
	// and the new cohort is findable by its own key.
	if c2, ok := p.CohortByGroupKey(f.nextKey); !ok || c2.ID != c.CohortID {
		t.Fatalf("the new cohort is not findable by its group key: %+v ok=%v", c2, ok)
	}
}

// TestItem2ValidFactOnGenesisCohortStateReusesTheEntry: `arena init` already
// writes cohort-1, so the same fact must not duplicate it.
func TestItem2ValidFactOnGenesisCohortStateReusesTheEntry(t *testing.T) {
	f := newMembershipFixture(t)
	oldKey := f.state.Params.GroupKey
	f.state.Params.Cohorts = []Cohort{{
		ID: legacyCohortID, Members: f.roster, Threshold: 2, Max: len(f.roster),
		GroupKey: oldKey, FrostPublic: f.state.Params.FrostPublic, CreatedH: 0,
	}}
	// `arena init` writes cohort-1 WITH the mint bundle, so the fixture mirrors
	// the top-level bundle into the entry exactly as the genesis writer does.
	f.state.Params = withCohortMint(f.state.Params)
	ev, c := f.fact(t, nil)
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("a valid fact must apply on a genesis-cohort chain, got %v", err)
	}
	p := f.state.Params
	if len(p.Cohorts) != 2 {
		t.Fatalf("want exactly two entries (no duplicate cohort-1), got %d: %+v", len(p.Cohorts), p.Cohorts)
	}
	if p.Cohorts[0].CreatedH != 0 {
		t.Fatalf("reusing the genesis entry must not rewrite createdH, got %d", p.Cohorts[0].CreatedH)
	}
	if p.Cohorts[1].ID != c.CohortID {
		t.Fatalf("second entry = %q, want %q", p.Cohorts[1].ID, c.CohortID)
	}
}

// ---------------------------------------------------------------------------
// The inbound route: decodeTx is the FIRST gate, and BOTH switches must carry
// the kind -- widening only FinalizeBlock leaves the fact unreachable.

func TestItem2DecodeTxAcceptsMembershipKind(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatalf("a membership fact must build a tx, got %v", err)
	}
	got, err := decodeTx(tx)
	if err != nil {
		t.Fatalf("decodeTx refused a membership fact: %v", err)
	}
	if got.Kind != KindMembership {
		t.Fatalf("decodeTx returned kind %d, want %d", got.Kind, KindMembership)
	}
	if got.Pubkey != f.roster[0].Pubkey {
		t.Fatalf("decodeTx did not authenticate the signer: %s", got.Pubkey)
	}
	// The gate is a widening, not a hole: an unknown kind is still refused.
	other, err := SignEvent(f.keys[f.roster[0].Pubkey], 1499, `{}`, [][]string{}, tNow)
	if err != nil {
		t.Fatal(err)
	}
	otherTx, err := json.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTx(otherTx); err == nil {
		t.Fatal("decodeTx must still refuse an unknown kind")
	}
}

func TestItem2KindNumberIs1453AndJoinsTheChainMap(t *testing.T) {
	if KindMembership != 1453 {
		t.Fatalf("KindMembership = %d, want the reserved membership-fact number", KindMembership)
	}
	// The chain's map must be EXACTLY the documented series: the membership fact
	// joins it, and the relay-only subjects (the join request and its approvals,
	// which the off-chain model keeps off the chain) must never be in it.
	want := map[string]int{
		"create":              KindCreate,
		"bid":                 KindBid,
		"chat":                KindChat,
		"outcome":             KindOutcome,
		"funding_abort":       KindFundingAbort,
		"state_commit":        KindStateCommit,
		"params":              KindParams,
		"lot":                 KindLot,
		"refused":             KindRefused,
		"committee_signature": KindCommitteeSignature,
		"membership":          KindMembership,
		"state_pulse":         KindStatePulse,
	}
	if len(AuctionKinds) != len(want) {
		t.Fatalf("the chain's kind map has %d entries, want %d: %v", len(AuctionKinds), len(want), AuctionKinds)
	}
	for name, kind := range want {
		got, ok := AuctionKinds[name]
		if !ok || got != kind {
			t.Fatalf("the chain's kind map must carry %s -> %d, got %d ok=%v", name, kind, got, ok)
		}
	}
	if !regularKind(KindMembership) {
		t.Fatalf("kind %d must stay in NIP-01's regular range", KindMembership)
	}
}

// appWithFixture is an App whose state is the fixture's, so CheckTx and
// FinalizeBlock run the real route.
func appWithFixture(f *membershipFixture, retain int64) *App {
	a := NewApp()
	a.st = f.state
	a.retain = retain
	return a
}

func TestItem2CheckTxAdmitsAndNeverResolvesTheAnchor(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	// NO lookup is wired at all: an unresolvable anchor must NOT be refused at
	// admission -- a rejection here is terminal for the loopback fan-out, so
	// the fact would be dropped rather than decided at delivery.
	withSeam(t, defaultSeam())
	a := appWithFixture(f, 0)
	resp, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != 0 {
		t.Fatalf("admission refused a valid fact over an unresolvable anchor: code %d %s", resp.Code, resp.Log)
	}
	if f.state.Params.Cohorts != nil {
		t.Fatal("admission must not mutate state")
	}
}

func TestItem2CheckTxRefusesNamedStructuralErrors(t *testing.T) {
	cases := []struct {
		name   string
		want   string
		mutate func(t *testing.T, f *membershipFixture, c *MembershipFactContent)
	}{
		{"incomplete approvals", ErrMembershipApprovalIncomplete.Error(), func(t *testing.T, f *membershipFixture, c *MembershipFactContent) {
			c.Approvals = c.Approvals[:1]
		}},
		{"bad threshold", ErrMembershipBadThreshold.Error(), func(t *testing.T, f *membershipFixture, c *MembershipFactContent) { c.Threshold = 5 }},
		{"bad member", ErrMembershipBadMember.Error(), func(t *testing.T, f *membershipFixture, c *MembershipFactContent) { c.Members[1].Index = 7 }},
		{"duplicate cohort id", ErrMembershipDuplicateCohort.Error(), func(t *testing.T, f *membershipFixture, c *MembershipFactContent) {
			// The cohort id is part of the admission digest, so the approvals
			// are re-made over the mutated admission: the refusal under test
			// is the state check, not the approval binding.
			c.CohortID = legacyCohortID
			c.Approvals = f.approvalsFor(t, c, f.roster...)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture(t)
			ev, _ := f.fact(t, func(c *MembershipFactContent) { tc.mutate(t, f, c) })
			tx, err := EventTransaction(*ev)
			if err != nil {
				t.Fatal(err)
			}
			a := appWithFixture(f, 0)
			resp, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Code == 0 {
				t.Fatalf("admission admitted a structurally bad fact (%s)", tc.name)
			}
			if !strings.Contains(resp.Log, tc.want) {
				t.Fatalf("admission refusal = %q, want it to name %s", resp.Log, tc.want)
			}
			if f.state.Params.Cohorts != nil {
				t.Fatal("a refused admission must not mutate state")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// The anchor is the PARENT block, and the anchor is not in the digest (§7.5).
//
// These four tests replace TestItem2CheckTxRefusesAnAnchorBelowTheRetainedWindow:
// the retained window no longer takes part in the state transition at all, so
// there is nothing left for that test to assert.

// cloneState is an honest deep copy of a State: it round-trips the JSON the
// chain hashes, and it checks that the copy still canonicalises identically, so
// a comparison between two copies is comparing two real starting points.
func cloneState(t *testing.T, s *State) *State {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out State
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.canonical(), s.canonical()) {
		t.Fatal("cloneState did not reproduce the state: the comparison would be meaningless")
	}
	return &out
}

// TestItem2TheAnchorIsNotRetentionBound is the reviewer's divergence probe made
// permanent. Two validators with DIFFERENT -retain-blocks settings must reach
// byte-identical state on the same fact at the same height: with the parent
// rule the anchor is a function of the block being finalised and of nothing
// else, so the node-local retention window cannot separate them.
//
// It FAILS on 6b10c67, in the second case. checkMembershipAnchor then applied
// `anchor >= current - retain` with the NODE-LOCAL retain (App.retain, the
// -retain-blocks flag), so the validator with the small window REFUSED a fact
// the others ACCEPTED: the two app hashes differed. A node-local input inside a
// state transition is a consensus split, which is exactly what this pins shut.
func TestItem2TheAnchorIsNotRetentionBound(t *testing.T) {
	cases := []struct {
		name      string
		deliverAt int64 // the block being finalised; the fixture's anchor is 5
		want      uint32
	}{
		{"the anchor is the parent of the block being finalised", 6, 0},
		{"the anchor is far below the block being finalised", 200, 2},
	}
	windows := []int64{0, 100, 100000} // -retain-blocks 0 / 100 / the default
	type outcome struct {
		window int64
		code   uint32
		log    string
		canon  []byte
		params []byte
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture(t)
			ev, _ := f.fact(t, nil)
			tx, err := EventTransaction(*ev)
			if err != nil {
				t.Fatal(err)
			}
			withSeam(t, f.lookup())

			got := make([]outcome, 0, len(windows))
			for _, w := range windows {
				a := appWithFixture(f, w)
				a.st = cloneState(t, f.state) // one clone per validator: same start, same fact
				res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
					Height: tc.deliverAt, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
				})
				if err != nil {
					t.Fatalf("retain %d: FinalizeBlock: %v", w, err)
				}
				if len(res.TxResults) != 1 {
					t.Fatalf("retain %d: want one tx result, got %d", w, len(res.TxResults))
				}
				params, err := json.Marshal(a.st.Params)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, outcome{
					window: w, code: res.TxResults[0].Code, log: res.TxResults[0].Log,
					canon: a.st.canonical(), params: params,
				})
			}
			// FIRST the divergence itself: same fact, same starting state, same
			// height -- and the node-local window must not separate the two.
			for _, o := range got[1:] {
				if !bytes.Equal(o.canon, got[0].canon) {
					t.Fatalf("-retain-blocks %d and %d reached DIFFERENT state on the same fact at the same height:\n %s\n %s",
						got[0].window, o.window, got[0].canon, o.canon)
				}
				if !bytes.Equal(o.params, got[0].params) {
					t.Fatalf("-retain-blocks %d and %d reached different Params:\n %s\n %s",
						got[0].window, o.window, got[0].params, o.params)
				}
			}
			for _, o := range got {
				if o.code != tc.want {
					t.Fatalf("-retain-blocks %d: tx code %d (%s), want %d", o.window, o.code, o.log, tc.want)
				}
			}
			// The parent case must have really APPLIED, so the equality above is
			// not "everyone refused".
			if tc.want == 0 && !bytes.Contains(got[0].params, []byte(`"cohort-2"`)) {
				t.Fatalf("the fact was not applied: %s", got[0].params)
			}
		})
	}
}

// TestItem2TheAnchorMustBeTheParent pins the rule directly, with no retention
// anywhere: the fact is accepted only when its anchor height is EXACTLY the
// parent of the block being finalised (`height == req.Height − 1`), never
// merely below it. The admitted case at the end is the admission gate, which
// has no height of its own and must never decide the anchor.
func TestItem2TheAnchorMustBeTheParent(t *testing.T) {
	f := newMembershipFixture(t) // the fact is anchored at height 5
	cases := []struct {
		name string
		env  membershipEnv
		want error
	}{
		{"the parent of the block being finalised (req.Height-1)", membershipEnv{Height: f.anchor + 1, Resolve: true}, nil},
		{"the grandparent (req.Height-2)", membershipEnv{Height: f.anchor + 2, Resolve: true}, ErrFactUnanchored},
		{"the block being finalised itself (req.Height)", membershipEnv{Height: f.anchor, Resolve: true}, ErrFactUnanchored},
		{"an anchor two blocks below even the parent", membershipEnv{Height: f.anchor + 3, Resolve: true}, ErrFactUnanchored},
		{"admission: structural only, the anchor is not decided here", membershipEnv{}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newMembershipFixture(t)
			ev, _ := fx.fact(t, nil)
			withSeam(t, fx.lookup())

			before := fx.state.canonical()
			beforeParams, err := json.Marshal(fx.state.Params)
			if err != nil {
				t.Fatal(err)
			}
			got := fx.state.applyMembershipFact(ev, tc.env)
			if !errors.Is(got, tc.want) {
				t.Fatalf("applier = %v, want %v", got, tc.want)
			}
			if tc.want != nil {
				// A refusal is a non-event: Params must be byte-identical.
				if after := fx.state.canonical(); !bytes.Equal(before, after) {
					t.Fatalf("a refused anchor mutated the state:\n before %s\n after  %s", before, after)
				}
				afterParams, err := json.Marshal(fx.state.Params)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(beforeParams, afterParams) {
					t.Fatalf("a refused anchor mutated Params: %s", afterParams)
				}
				return
			}
			if len(fx.state.Params.Cohorts) != 2 {
				t.Fatalf("an accepted fact must materialise and append: %+v", fx.state.Params.Cohorts)
			}
		})
	}
}

// TestItem2TheAnchorIsNotInTheAdmissionDigest is the second half of the pair:
// the approval round is MANUAL and OFF-CHAIN, so it must not be block-bound.
// Moving the anchor after the round neither changes the digest nor invalidates
// a signature, which leaves the SUBMITTER choosing the anchor at submission
// time. On 6b10c67 this fails: height and blockHash were covered, so the fact
// could only ever be delivered in the block immediately after the one the
// approvers saw -- impossible for a round that takes minutes or days.
//
// Replay does NOT regress by uncoupling the two: the cohort id closes it (see
// TestItem2ReplayIsClosedByTheCohortID).
func TestItem2TheAnchorIsNotInTheAdmissionDigest(t *testing.T) {
	f := newMembershipFixture(t)
	base := f.defaultFactContent(t)
	baseDigest, err := base.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	moved := base
	moved.Height = base.Height + 37
	moved.BlockHash = strings.Repeat("cd", 32)
	movedDigest, err := moved.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(movedDigest, baseDigest) {
		t.Fatal("the anchor changes the admission digest: the approval round would be bound to a block")
	}

	// END TO END: an approval round that ran BEFORE the anchor was chosen
	// authorises the fact at whatever anchor the submitter picks -- here the
	// block that is genuinely the parent of the block being finalised.
	payload := base
	payload.Height, payload.BlockHash = 0, "" // the round signs the payload, not a block
	round := f.approvalsFor(t, &payload, f.roster...)
	submit := payload
	submit.Height, submit.BlockHash, submit.Approvals = f.anchor, f.hash, round
	ev, err := BuildMembershipFactEvent(f.keys[f.roster[0].Pubkey], submit, tNow)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("an approval round made before the anchor was chosen must authorise the fact: %v", err)
	}
	if len(f.state.Params.Cohorts) != 2 {
		t.Fatalf("the fact did not apply: %+v", f.state.Params.Cohorts)
	}

	// The same approvals do NOT authorise the anchor rule being skipped: a fact
	// anchored somewhere that is not the parent is refused, so the anchor stays
	// a freshness stamp rather than decoration. (Its approvals are still good --
	// the anchor is not covered -- so the refusal is purely about the anchor.)
	f2 := newMembershipFixture(t)
	stale, _ := f2.fact(t, func(c *MembershipFactContent) {
		c.Height, c.BlockHash = f2.anchor+1, f2.hash
	})
	withSeam(t, f2.lookup())
	before := f2.state.canonical()
	beforeParams, err := json.Marshal(f2.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	if err := f2.state.applyMembershipFact(stale, f2.env()); !errors.Is(err, ErrFactUnanchored) {
		t.Fatalf("a fact anchored away from the parent = %v, want %v", err, ErrFactUnanchored)
	}
	if after := f2.state.canonical(); !bytes.Equal(before, after) {
		t.Fatalf("a fact anchored away from the parent moved the state:\n before %s\n after  %s", before, after)
	}
	afterParams, err := json.Marshal(f2.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeParams, afterParams) {
		t.Fatalf("a fact anchored away from the parent moved Params: %s", afterParams)
	}
}

// TestItem2ReplayIsClosedByTheCohortID: with the anchor OUT of the digest, the
// anchor is no longer what closes replay, so prove what does. Params.Cohorts is
// unique and append-only, so a second fact naming a cohort id that is already
// committed cannot redefine a key that locks may already be bound to.
//
// It is TWO cases, because "the same bytes again" and "a second, freshly
// approved fact naming the same cohort" are refused by different names: an
// exact replay is refused before the cohort id is ever reached (its approvals
// come from the roster the first delivery superseded), while a fact approved by
// the roster now in force is refused by ErrMembershipDuplicateCohort itself.
// Both must leave the state byte-identical.
func TestItem2ReplayIsClosedByTheCohortID(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil)
	withSeam(t, f.lookup())
	if err := f.state.applyMembershipFact(ev, f.env()); err != nil {
		t.Fatalf("the first delivery must apply, got %v", err)
	}
	applied := f.state.canonical()
	appliedParams, err := json.Marshal(f.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(t *testing.T, what string) {
		t.Helper()
		if after := f.state.canonical(); !bytes.Equal(applied, after) {
			t.Fatalf("%s mutated the state:\n before %s\n after  %s", what, applied, after)
		}
		afterParams, err := json.Marshal(f.state.Params)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(appliedParams, afterParams) {
			t.Fatalf("%s mutated Params:\n before %s\n after  %s", what, appliedParams, afterParams)
		}
		if len(f.state.Params.Cohorts) != 2 {
			t.Fatalf("%s changed the cohort list: %+v", what, f.state.Params.Cohorts)
		}
	}

	// (1) The SAME event, byte for byte, delivered again -- a proposer
	// re-including the tx, or a block replayed after a restart. Deliberately
	// asserted as a refusal and NOT as one particular name: after the first
	// delivery the pre-change roster IS the new cohort, so the old set's
	// approvals are stale and that check fires first.
	if err := f.state.applyMembershipFact(ev, f.env()); err == nil {
		t.Fatal("a replayed fact must be refused")
	}
	unchanged(t, "a replay")

	// (2) A SECOND, otherwise-valid fact that re-uses the committed cohort id:
	// the roster now in force approves it, its key is fresh, its anchor is the
	// parent -- its ONLY defect is the id. That is the route the spec names.
	k := newPoint(t)
	second := MembershipFactContent{
		Schema: MembershipFactSchema, CohortID: "cohort-2",
		Members: []ValidatorKey{
			{Pubkey: f.roster[0].Pubkey, Name: "v1", Index: 1},
			{Pubkey: f.joiner, Name: "v3", Index: 2},
		},
		Threshold: 2, Max: 2, GroupKey: k, FrostPublic: pkpFor(t, k, 2),
		RequestID: strings.Repeat("9f", 32), Height: f.anchor, BlockHash: f.hash,
	}
	rosterNow := f.state.Params.Validators
	if len(rosterNow) != 2 {
		t.Fatalf("the first delivery must repoint the roster, got %+v", rosterNow)
	}
	second.Approvals = f.approvalsFor(t, &second, rosterNow...)
	ev2, err := BuildMembershipFactEvent(f.keys[rosterNow[0].Pubkey], second, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.state.applyMembershipFact(ev2, f.env()); !errors.Is(err, ErrMembershipDuplicateCohort) {
		t.Fatalf("a second fact re-using a committed cohort id = %v, want %v", err, ErrMembershipDuplicateCohort)
	}
	unchanged(t, "a second fact re-using the cohort id")
}

func TestItem2FinalizeBlockAppliesTheFact(t *testing.T) {
	f := newMembershipFixture(t)
	oldKey := f.state.Params.GroupKey
	ev, c := f.fact(t, nil)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	a := appWithFixture(f, 0)
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.TxResults) != 1 || res.TxResults[0].Code != 0 {
		t.Fatalf("delivery refused a valid fact: %+v", res.TxResults)
	}
	p := f.state.Params
	if len(p.Cohorts) != 2 {
		t.Fatalf("want the materialised legacy entry plus the new cohort, got %+v", p.Cohorts)
	}
	if groupKeyX(p.Cohorts[0].GroupKey) != groupKeyX(oldKey) {
		t.Fatalf("the pre-change set was not materialised first: %+v", p.Cohorts[0])
	}
	if groupKeyX(p.GroupKey) != groupKeyX(c.GroupKey) {
		t.Fatalf("the top-level key was not repointed: %s", p.GroupKey)
	}
	if len(f.state.Rejections) != 0 {
		t.Fatalf("a valid fact must not be recorded as a rejection: %+v", f.state.Rejections)
	}
}

func TestItem2FinalizeBlockRefusesAndRecordsTheRefusal(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, func(c *MembershipFactContent) { c.Approvals = c.Approvals[:1] })
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	a := appWithFixture(f, 0)
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.TxResults) != 1 || res.TxResults[0].Code == 0 {
		t.Fatalf("delivery admitted an incomplete approval set: %+v", res.TxResults)
	}
	if !strings.Contains(res.TxResults[0].Log, ErrMembershipApprovalIncomplete.Error()) {
		t.Fatalf("refusal log = %q, want %s", res.TxResults[0].Log, ErrMembershipApprovalIncomplete)
	}
	// Params is untouched: the only change is the recorded rejection.
	bp, err := json.Marshal(f.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bp), `"cohort-2"`) {
		t.Fatalf("a refused fact mutated Params: %s", bp)
	}
	if len(f.state.Rejections) != 1 {
		t.Fatalf("the refusal must be recorded: %+v", f.state.Rejections)
	}
	if f.state.Rejections[0].Kind != KindMembership {
		t.Fatalf("the rejection must name the fact's kind: %+v", f.state.Rejections[0])
	}
}

func TestItem2FinalizeBlockResolvesTheAnchorWithTheWiredLookup(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	// The seam is wired to a REAL prior block: the fact is accepted.
	withSeam(t, f.lookup())
	a := appWithFixture(f, 0)
	res, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.TxResults[0].Code != 0 {
		t.Fatalf("a fact anchored to a resolvable block must be accepted: %+v", res.TxResults[0])
	}

	// The same fact with the DEFAULT seam: delivery refuses, and the refusal
	// names the missing seam, not the fact.
	f2 := newMembershipFixture(t)
	ev2, _ := f2.fact(t, nil)
	tx2, err := EventTransaction(*ev2)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, defaultSeam())
	a2 := appWithFixture(f2, 0)
	res2, err := a2.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f2.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.TxResults[0].Code == 0 {
		t.Fatal("delivery must refuse when no anchor lookup is wired")
	}
	if !strings.Contains(res2.TxResults[0].Log, ErrAnchorLookupUnavailable.Error()) {
		t.Fatalf("refusal = %q, want %s", res2.TxResults[0].Log, ErrAnchorLookupUnavailable)
	}
}

// TestItem2AnchoredToTheNewestCommittedBlock: the anchor may be the block
// immediately below the one being finalised -- the case CheckTx must NOT reject
// on (it has no height of its own).
func TestItem2AnchoredToTheNewestCommittedBlock(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil)
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	a := appWithFixture(f, 0)
	// At admission the app's height is H-1 == the anchor: admitted.
	a.st.Height = f.anchor
	resp, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code != 0 {
		t.Fatalf("a fact anchored to the newest committed block must be admitted: %d %s", resp.Code, resp.Log)
	}
	// And delivered in the very next block: accepted.
	fin, err := a.FinalizeBlock(context.Background(), &abci.FinalizeBlockRequest{
		Height: f.anchor + 1, Time: time.Unix(tNow, 0), Txs: [][]byte{tx},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fin.TxResults[0].Code != 0 {
		t.Fatalf("the same fact must be accepted at delivery: %+v", fin.TxResults[0])
	}
}
