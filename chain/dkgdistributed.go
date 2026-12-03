package main

// DISTRIBUTED FROST DKG — each participant runs on its OWN machine.
//
// THE PROBLEM. `arena init` runs the DKG as a LOOP on one machine (frostDKG in
// frost.go): it calls dkg1 four times in-process, then dkg2 four times, then
// dkg3 four times, and writes all four key packages into four directories on
// that same disk. That is why a validator set cannot be created by people on
// separate machines: not because the cryptography cannot do it, but because
// the orchestrator assumes it owns every participant.
//
// THE TOOL IS ALREADY STATELESS. frost/src/main.rs says so plainly: "State (key
// shares, nonces) is kept by the caller, never here", and dkg1/dkg2/dkg3 are
// pure functions over JSON. So the missing piece is not mathematics. It is a
// coordinator that MOVES MESSAGES instead of holding secrets.
//
// ⚠️ WHY THIS FILE BINDS A DECLARED SPEC, AND NOT JUST A COUNT.
//
// An earlier version checked each round's size against the participant's own
// `max`, which the CALLER supplies. An independent audit showed that is
// self-referential: a coordinator can construct a sub-set of participants at a
// smaller `max`, feed them a consistent smaller round-1 map, and every guard
// passes — yielding a group key and threshold the DECLARED cohort can never
// match (3-of-4 silently becomes 3-of-3). Nothing in the round told a
// participant what the cohort was MEANT to be. That flaw was reproduced before
// it was fixed.
//
// The fix: the ceremony is bound to a `dkgSpec` — the declared member set and
// threshold — which each participant takes from ITS OWN source of truth (its
// membership intent), never from a coordinator's message. Every package is
// announced with the spec hash it was produced under, and every receiver
// refuses a mismatch BY NAME. A sub-set cannot hide, because its members are
// running under a different hash from the one they were told to expect.
//
// WHAT IT DELIBERATELY DOES NOT DO. It does not store secrets for anyone else,
// it does not run another participant's round, and it does not write another
// participant's key file. A coordinator that can see a peer's dkg secret can
// reconstruct that peer's share — so the secret stays in the process that
// generated it and only the PUBLIC package travels.
//
// SCOPE. This is the mechanism, unit-tested against an in-memory mesh. Wiring
// it into `arena init`/the join flow, and the membership fact that makes the
// resulting cohort usable (see STEP-4-PATH.md §2), are separate steps.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// dkgMaxSet is the FROST tool's own ceiling. frost/src/main.rs:67 rejects
// `max > 16` together with `min` outside `2..max`, so a ceremony above it can
// only fail inside the tool; refusing here names the reason first.
const dkgMaxSet = 16

// dkgSpec is the DECLARED ceremony: who is in it and what threshold it uses.
//
// It must come from the participant's own trusted state, never from a
// coordinator's message, or the size check degrades back into the
// self-referential flaw this type exists to remove.
//
// ⚠️ THE PARTICIPANT ID SPACE IS DENSE, AND THAT IS THE TOOL'S CONSTRAINT, NOT
// OURS. frost/src/main.rs `num_of` maps an Identifier back to a u16 by scanning
// `(1..=max)`, so a participant id must be in 1..max — the id IS a position.
// A set of 8 therefore uses ids 1..8, and a "non-contiguous" set such as
// {2,5,7} is refused by the tool with "unknown participant".
//
// The consequence for membership, stated plainly because it shapes the
// membership fact: when a set grows, the NEW cohort renumbers its members to a
// dense 1..n. The member INDEX inside a cohort is therefore positional, and the
// STABLE thing across cohorts is the member's Nostr pubkey — which is why the
// membership fact must carry pubkey -> index, and why nothing may treat the
// index as a durable identity.
type dkgSpec struct {
	Max     int   `json:"max"`
	Min     int   `json:"min"`
	Members []int `json:"members"` // must be exactly 1..Max, in that order
}

// check validates the spec against the tool's real bounds.
func (s dkgSpec) check() error {
	if s.Max < 2 || s.Max > dkgMaxSet {
		return fmt.Errorf("dkg: set size %d is outside 2..%d (the signing tool's own bound)", s.Max, dkgMaxSet)
	}
	if s.Min < 2 || s.Min > s.Max {
		return fmt.Errorf("dkg: threshold %d is not in 2..%d", s.Min, s.Max)
	}
	if len(s.Members) != s.Max {
		return fmt.Errorf("dkg: declared %d members for a set size of %d", len(s.Members), s.Max)
	}
	// The ids must be exactly 1..Max. frost/src/main.rs `num_of` scans
	// `(1..=max)` to name a participant, so a gap or a duplicate produces
	// "unknown participant" from the tool; refusing here names the reason first.
	seen := map[int]bool{}
	for _, id := range s.Members {
		if id < 1 || id > s.Max {
			return fmt.Errorf("dkg: member id %d is outside the tool's dense 1..%d", id, s.Max)
		}
		if seen[id] {
			return fmt.Errorf("dkg: member id %d appears twice", id)
		}
		seen[id] = true
	}
	for i := 1; i <= s.Max; i++ {
		if !seen[i] {
			return fmt.Errorf("dkg: member id %d is missing: the tool requires a dense 1..%d (num_of scans 1..=max)", i, s.Max)
		}
	}
	return nil
}

// Hash is a canonical, order-independent commitment to the declared ceremony.
// Every package is announced with this value, so two participants running under
// DIFFERENT declarations are detected on the first exchange rather than ending
// with key material that can never be used together.
func (s dkgSpec) Hash() string {
	ids := append([]int(nil), s.Members...)
	sort.Ints(ids)
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, strconv.Itoa(id))
	}
	canon := fmt.Sprintf("dkg-spec-v1|max=%d|min=%d|members=%s", s.Max, s.Min, strings.Join(parts, ","))
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:])
}

// dkgAnnounce is a round-1 package plus the declaration it was produced under.
// The package is PUBLIC; the spec hash is what makes a sub-set detectable.
type dkgAnnounce struct {
	SpecHash string          `json:"spec_hash"`
	Package  json.RawMessage `json:"package"`
}

// dkgRound1 is one participant's first-round output. Package is PUBLIC and
// travels; Secret never leaves the process that made it.
type dkgRound1 struct {
	Secret  json.RawMessage `json:"secret"`
	Package json.RawMessage `json:"package"`
}

// dkgRound2 is one participant's second-round output, addressed per recipient.
type dkgRound2 struct {
	Secret json.RawMessage            `json:"secret"`
	Round2 map[string]json.RawMessage `json:"round2"`
}

// dkgFinal is what a participant keeps after round three.
type dkgFinal struct {
	KeyPackage json.RawMessage `json:"key_package"`
	PublicKeyP json.RawMessage `json:"public_key_package"`
	GroupKey   string          `json:"group_key"`
}

// dkgParticipant is one member of the ceremony, holding ONLY its own secrets.
// It is the whole point of the distributed design: there is no struct anywhere
// that holds two participants' secrets.
type dkgParticipant struct {
	id   int
	spec dkgSpec

	secret1 json.RawMessage // this participant's round-1 secret
	secret2 json.RawMessage // this participant's round-2 secret
}

// newDKGParticipant seeds one member from a DECLARED spec. `id` must be one of
// the spec's members: a participant outside the declared set cannot be
// constructed, so it can never contribute to a set it does not belong to.
func newDKGParticipant(spec dkgSpec, id int) (*dkgParticipant, error) {
	if err := spec.check(); err != nil {
		return nil, err
	}
	if !containsID(spec.Members, id) {
		return nil, fmt.Errorf("dkg: participant %d is not a declared member", id)
	}
	return &dkgParticipant{id: id, spec: spec}, nil
}

func containsID(ids []int, want int) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// Round1 runs dkg1 locally and returns THIS participant's announcement. The
// secret is retained only inside this participant.
func (p *dkgParticipant) Round1(call func(string, any, any) error) (dkgAnnounce, error) {
	var o dkgRound1
	if err := call("dkg1", map[string]int{"id": p.id, "max": p.spec.Max, "min": p.spec.Min}, &o); err != nil {
		return dkgAnnounce{}, fmt.Errorf("dkg1: %w", err)
	}
	if len(o.Secret) == 0 || len(o.Package) == 0 {
		return dkgAnnounce{}, errors.New("dkg1: empty secret or package")
	}
	p.secret1 = o.Secret
	return dkgAnnounce{SpecHash: p.spec.Hash(), Package: o.Package}, nil
}

// Round2 takes EVERY OTHER participant's announcement and returns the packages
// addressed to those others.
//
// It refuses, by name: an announcement produced under a DIFFERENT declaration
// (the sub-set attack), a set that is not exactly the declared members minus
// self, and a package addressed to itself.
func (p *dkgParticipant) Round2(round1 map[int]dkgAnnounce, call func(string, any, any) error) (map[int]json.RawMessage, error) {
	if p.secret1 == nil {
		return nil, errors.New("dkg2: round 1 has not run")
	}
	others, err := p.others(round1)
	if err != nil {
		return nil, err
	}
	var o dkgRound2
	if err := call("dkg2", map[string]any{"secret": p.secret1, "round1": others}, &o); err != nil {
		return nil, fmt.Errorf("dkg2: %w", err)
	}
	if len(o.Secret) == 0 {
		return nil, errors.New("dkg2: empty secret")
	}
	// Every recipient must be a declared peer, never self.
	out := make(map[int]json.RawMessage, len(o.Round2))
	for to, pkg := range o.Round2 {
		n, err := strconv.Atoi(to)
		if err != nil || !containsID(p.spec.Members, n) {
			return nil, fmt.Errorf("dkg2: addressed a package to %q, which is not a declared member", to)
		}
		if n == p.id {
			return nil, errors.New("dkg2: addressed a package to itself")
		}
		out[n] = pkg
	}
	if len(out) != p.spec.Max-1 {
		return nil, fmt.Errorf("dkg2: produced %d packages for %d peers", len(out), p.spec.Max-1)
	}
	p.secret2 = o.Secret
	return out, nil
}

// Final takes everyone else's round-2 packages and returns THIS participant's
// key package. This is the only step that yields key material, and it yields
// only the caller's own.
//
// It verifies the round-1 set is still exactly the declared members, that the
// round-2 inbox covers exactly the declared peers, and — when `expectGroupKey`
// is non-empty — that the resulting group key is the one the set agreed. A DKG
// that yields two different group keys has silently split the set, and that
// failure otherwise surfaces much later as a signature that cannot assemble.
func (p *dkgParticipant) Final(round1 map[int]dkgAnnounce, inbox map[int]json.RawMessage, expectGroupKey string, call func(string, any, any) error) (dkgFinal, error) {
	if p.secret2 == nil {
		return dkgFinal{}, errors.New("dkg3: round 2 has not run")
	}
	others1, err := p.others(round1)
	if err != nil {
		return dkgFinal{}, err
	}
	// The inbox must cover EXACTLY the declared peers. A length check alone
	// would accept {2,3,4} where 4 carries 2's package and 4 is missing.
	missing := p.peerSet()
	byIdx := make(map[string]json.RawMessage, len(inbox))
	for id, pkg := range inbox {
		if id == p.id {
			return dkgFinal{}, errors.New("dkg3: inbox contains a package from itself")
		}
		if _, ok := missing[id]; !ok {
			return dkgFinal{}, fmt.Errorf("dkg3: inbox has unexpected participant %d", id)
		}
		if len(pkg) == 0 {
			return dkgFinal{}, fmt.Errorf("dkg3: inbox package from %d is empty", id)
		}
		delete(missing, id)
		byIdx[strconv.Itoa(id)] = pkg
	}
	if len(missing) != 0 {
		return dkgFinal{}, fmt.Errorf("dkg3: inbox is missing participant(s) %v", sortedDKGIDs(missing))
	}

	var o dkgFinal
	if err := call("dkg3", map[string]any{"secret": p.secret2, "round1": others1, "round2": byIdx}, &o); err != nil {
		return dkgFinal{}, fmt.Errorf("dkg3: %w", err)
	}
	if len(o.KeyPackage) == 0 || o.GroupKey == "" {
		return dkgFinal{}, errors.New("dkg3: empty key package or group key")
	}
	if expectGroupKey != "" && o.GroupKey != expectGroupKey {
		return dkgFinal{}, fmt.Errorf("dkg3: group key %s disagrees with the set's %s", o.GroupKey, expectGroupKey)
	}
	// The secrets have done their work; drop them so a long-lived process does
	// not keep DKG material around after the ceremony.
	p.secret1, p.secret2 = nil, nil
	return o, nil
}

// peerSet is the declared members minus self, as a set to consume.
func (p *dkgParticipant) peerSet() map[int]struct{} {
	out := make(map[int]struct{}, p.spec.Max-1)
	for _, id := range p.spec.Members {
		if id != p.id {
			out[id] = struct{}{}
		}
	}
	return out
}

// others validates the received announcements against THIS participant's
// declaration and returns the peers' packages keyed as the tool expects.
//
// This is where the sub-set attack dies: every announcement must carry the same
// spec hash, and the id set must be exactly the declared members minus self. A
// coordinator running a smaller ceremony produces a different hash; one mixing
// participants produces a different id set.
func (p *dkgParticipant) others(m map[int]dkgAnnounce) (map[string]json.RawMessage, error) {
	want := p.spec.Hash()
	missing := p.peerSet()
	out := make(map[string]json.RawMessage, len(missing))
	for id, ann := range m {
		if id == p.id {
			if len(ann.Package) == 0 {
				return nil, errors.New("dkg: own round-1 package is empty")
			}
			continue
		}
		if _, ok := missing[id]; !ok {
			return nil, fmt.Errorf("dkg: round-1 set has participant %d, which this declaration does not contain", id)
		}
		if ann.SpecHash != want {
			return nil, fmt.Errorf("dkg: participant %d is running under declaration %s, but this one declared %s — the set sizes differ", id, shortHash(ann.SpecHash), shortHash(want))
		}
		if len(ann.Package) == 0 {
			return nil, fmt.Errorf("dkg: round-1 package for %d is empty", id)
		}
		delete(missing, id)
		out[strconv.Itoa(id)] = ann.Package
	}
	if len(missing) != 0 {
		return nil, fmt.Errorf("dkg: round-1 set is missing declared member(s) %v", sortedDKGIDs(missing))
	}
	return out, nil
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func sortedDKGIDs(m map[int]struct{}) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// runDKGInMemory runs the whole ceremony with every participant in ONE PROCESS.
//
// ⚠️ TEST/SIMULATION HELPER ONLY. It deliberately breaks the separation property
// this file documents — every secret lives in this one process — which is
// acceptable only because nothing here touches a real key. Do NOT use it to
// create a production set: drive the round handlers over the mesh instead, so
// each participant stays on its own machine.
func runDKGInMemory(spec dkgSpec, call func(string, any, any) error) (map[int]dkgFinal, error) {
	if err := spec.check(); err != nil {
		return nil, err
	}
	parts := make([]*dkgParticipant, 0, spec.Max)
	for _, id := range spec.Members {
		p, err := newDKGParticipant(spec, id)
		if err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}

	// Round 1: everyone produces an announcement; only packages are collected.
	round1 := make(map[int]dkgAnnounce, spec.Max)
	for _, p := range parts {
		ann, err := p.Round1(call)
		if err != nil {
			return nil, err
		}
		round1[p.id] = ann
	}

	// Round 2: each participant addresses packages to the others. Every
	// participant needs its OWN inner map to receive into; allocating only the
	// outer map leaves the inboxes nil and panics on the first delivery.
	inbox := make(map[int]map[int]json.RawMessage, spec.Max)
	for _, id := range spec.Members {
		inbox[id] = map[int]json.RawMessage{}
	}
	for _, p := range parts {
		outs, err := p.Round2(round1, call)
		if err != nil {
			return nil, err
		}
		for to, pkg := range outs {
			inbox[to][p.id] = pkg
		}
	}

	// Round 3: the first DECLARED participant establishes the agreed key, so the
	// choice does not depend on map iteration order; the rest must match it.
	finals := make(map[int]dkgFinal, spec.Max)
	first := ""
	for _, id := range spec.Members {
		idx := -1
		for i, p := range parts {
			if p.id == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("dkg: declared member %d has no participant", id)
		}
		f, err := parts[idx].Final(round1, inbox[id], first, call)
		if err != nil {
			return nil, err
		}
		if first == "" {
			first = f.GroupKey
		}
		finals[id] = f
	}
	return finals, nil
}

// dkgSet is the set-wide view a cohort record needs: the agreed group key, the
// declaration it was produced under, and each member's PUBLIC package. It
// contains no secrets and is safe to commit.
type dkgSet struct {
	GroupKey string                  `json:"groupKey"`
	SpecHash string                  `json:"specHash"`
	Members  map[int]json.RawMessage `json:"members"`
}
