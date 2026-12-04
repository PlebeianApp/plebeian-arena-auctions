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

// pkpFor is a minimal FROST public key package: the chain only ever reads the
// verifying key out of it (the shares are the ceremony's business).
func pkpFor(groupKey string) json.RawMessage {
	return json.RawMessage(`{"verifying_key":"` + groupKey + `"}`)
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
		FrostPublic:    pkpFor(curKey),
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
		nextKey: nextKey, nextPKP: pkpFor(nextKey),
		request: strings.Repeat("7e", 32), anchor: 5, hash: strings.Repeat("ab", 32),
	}
}

// approvals builds one approval from each named roster member over the
// fixture's request id. The signature is BIP-340 over the request id's 32
// bytes, which is what the fact's approval set is defined as.
func (f *membershipFixture) approvals(t *testing.T, members ...ValidatorKey) []MembershipApproval {
	t.Helper()
	req, err := hex.DecodeString(f.request)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]MembershipApproval, 0, len(members))
	for _, m := range members {
		sk, ok := f.keys[m.Pubkey]
		if !ok {
			t.Fatalf("no key held for %s", m.Pubkey)
		}
		sig, err := schnorr.Sign(sk, req)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
	}
	return out
}

// defaultFactContent is a VALID fact: a second cohort of two members (the
// current validator plus the joiner), threshold 2, a new group key with a
// matching package, and one approval from every pre-change roster member.
func (f *membershipFixture) defaultFactContent(t *testing.T) MembershipFactContent {
	t.Helper()
	return MembershipFactContent{
		Schema:      MembershipFactSchema,
		CohortID:    "cohort-2",
		Members:     []ValidatorKey{{Pubkey: f.roster[0].Pubkey, Name: "v1", Index: 1}, {Pubkey: f.joiner, Name: "v3", Index: 2}},
		Threshold:   2,
		Max:         2,
		GroupKey:    f.nextKey,
		FrostPublic: f.nextPKP,
		RequestID:   f.request,
		Approvals:   f.approvals(t, f.roster...),
		Height:      f.anchor,
		BlockHash:   f.hash,
	}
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

// env is the delivery gate's environment: the anchor is one below the block
// being finalised, so `height < current` holds.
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
					GroupKey: newPoint(t), FrostPublic: pkpFor(newPoint(t)), CreatedH: 1,
				}}
				ev, _ := f.fact(t, nil)
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "3 the reserved legacy id cohort-1 (before materialisation)",
			want: ErrMembershipDuplicateCohort,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.CohortID = legacyCohortID })
				return f.state, ev, f.env(), f.lookup()
			},
		},
		{
			name: "4 the group key collides with an existing cohort",
			want: ErrMembershipKeyCollision,
			build: func(t *testing.T, f *membershipFixture) (*State, *Event, membershipEnv, BlockHashLookup) {
				f.state.Params.Cohorts = []Cohort{{
					ID: "cohort-7", Members: f.roster, Threshold: 2, Max: 2,
					GroupKey: f.nextKey, FrostPublic: pkpFor(f.nextKey), CreatedH: 1,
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
				// the identity, so this must collide.
				legacy := f.state.Params.GroupKey
				flipped := "03" + legacy[2:]
				if legacy[:2] == "03" {
					flipped = "02" + legacy[2:]
				}
				ev, _ := f.fact(t, func(c *MembershipFactContent) {
					c.GroupKey = flipped
					c.FrostPublic = pkpFor(flipped)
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
			name: "6 indices are not a dense 1..Max permutation (a gap)",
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
					// A valid signature by the RIGHT member, over the WRONG
					// request: the set is not over one request id.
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
					req, _ := hex.DecodeString(c.RequestID)
					sig, err := schnorr.Sign(f.joinerSk, req)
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
				ev, _ := f.fact(t, func(c *MembershipFactContent) { c.FrostPublic = pkpFor(newPoint(t)) })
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
		mutate func(c *MembershipFactContent)
	}{
		{"incomplete approvals", ErrMembershipApprovalIncomplete.Error(), func(c *MembershipFactContent) { c.Approvals = c.Approvals[:1] }},
		{"bad threshold", ErrMembershipBadThreshold.Error(), func(c *MembershipFactContent) { c.Threshold = 5 }},
		{"bad member", ErrMembershipBadMember.Error(), func(c *MembershipFactContent) { c.Members[1].Index = 7 }},
		{"duplicate cohort id", ErrMembershipDuplicateCohort.Error(), func(c *MembershipFactContent) { c.CohortID = legacyCohortID }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newMembershipFixture(t)
			ev, _ := f.fact(t, tc.mutate)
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

func TestItem2CheckTxRefusesAnAnchorBelowTheRetainedWindow(t *testing.T) {
	f := newMembershipFixture(t)
	ev, _ := f.fact(t, nil) // anchored at height 5
	tx, err := EventTransaction(*ev)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, f.lookup())
	a := appWithFixture(f, 10)
	a.st.Height = 100 // newest committed block, well past the anchor
	resp, err := a.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: tx})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Code == 0 {
		t.Fatal("an anchor below the retained window must be refused structurally at admission")
	}
	if !strings.Contains(resp.Log, ErrFactUnanchored.Error()) {
		t.Fatalf("refusal = %q, want %s", resp.Log, ErrFactUnanchored)
	}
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
