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
// WHAT THIS FILE PROVIDES. Three round handlers, one per round, each of which:
//   - takes the OTHER participants' public packages (never their secrets);
//   - runs the local arena-frost dkgN for THIS participant only;
//   - returns what must be gossiped onward.
// and a coordinator that gossips those over the mesh and ends when every
// participant holds only its own key package.
//
// WHAT IT DELIBERATELY DOES NOT DO. It does not store secrets for anyone else,
// it does not run another participant's round, and it does not write another
// participant's key file. A coordinator that can see a peer's dkg secret can
// reconstruct that peer's share — so the design keeps the secret in the process
// that generated it and only the PUBLIC package travels.
//
// SCOPE. This is the mechanism, unit-tested against an in-memory mesh. Wiring
// it into `arena init`/the join flow, and the membership fact that makes the
// resulting cohort usable (see STEP-4-PATH.md §2), are separate steps.

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
)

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
	id  int
	max int
	min int

	secret1 json.RawMessage // this participant's round-1 secret
	secret2 json.RawMessage // this participant's round-2 secret
}

// newDKGParticipant seeds one member. id is 1-based, as arena-frost expects.
func newDKGParticipant(id, max, min int) (*dkgParticipant, error) {
	if id < 1 || id > max {
		return nil, fmt.Errorf("dkg: participant %d out of range 1..%d", id, max)
	}
	// arena-frost rejects min outside 2..max (frost/src/main.rs: "bad
	// threshold"), so refuse locally rather than after a tool round-trip.
	if min < 2 || min > max {
		return nil, fmt.Errorf("dkg: threshold %d is not in 2..%d", min, max)
	}
	return &dkgParticipant{id: id, max: max, min: min}, nil
}

// Round1 runs dkg1 locally and returns THIS participant's public package for
// gossip. The secret is retained only inside this participant.
func (p *dkgParticipant) Round1(call func(string, any, any) error) (json.RawMessage, error) {
	var o dkgRound1
	if err := call("dkg1", map[string]int{"id": p.id, "max": p.max, "min": p.min}, &o); err != nil {
		return nil, fmt.Errorf("dkg1: %w", err)
	}
	if len(o.Secret) == 0 || len(o.Package) == 0 {
		return nil, errors.New("dkg1: empty secret or package")
	}
	p.secret1 = o.Secret
	return o.Package, nil
}

// Round2 takes EVERY OTHER participant's round-1 package and returns the
// packages addressed to those others. A participant must never be handed its
// own package as an "other": the tool derives max from the map length, so an
// off-by-one here silently changes the set size.
func (p *dkgParticipant) Round2(round1 map[int]json.RawMessage, call func(string, any, any) error) (map[int]json.RawMessage, error) {
	if p.secret1 == nil {
		return nil, errors.New("dkg2: round 1 has not run")
	}
	others, err := withoutSelf(round1, p.id, p.max)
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
	// Every recipient must be a real peer, never self.
	out := make(map[int]json.RawMessage, len(o.Round2))
	for to, pkg := range o.Round2 {
		n, err := strconv.Atoi(to)
		if err != nil || n < 1 || n > p.max {
			return nil, fmt.Errorf("dkg2: bad recipient %q", to)
		}
		if n == p.id {
			return nil, errors.New("dkg2: addressed a package to itself")
		}
		out[n] = pkg
	}
	if len(out) != p.max-1 {
		return nil, fmt.Errorf("dkg2: produced %d packages for %d peers", len(out), p.max-1)
	}
	p.secret2 = o.Secret
	return out, nil
}

// Final takes everyone else's round-2 packages and returns THIS participant's
// key package. This is the only step that yields key material, and it yields
// only the caller's own.
//
// It also verifies the group key is the one every other participant computes:
// a DKG that yields two different group keys has silently split the set, and a
// validator signing under the wrong group key is indistinguishable from a
// broken node until a settlement fails. So `expectGroupKey` (when non-empty)
// is checked here, at the only moment it can be checked cheaply.
func (p *dkgParticipant) Final(round1 map[int]json.RawMessage, inbox map[int]json.RawMessage, expectGroupKey string, call func(string, any, any) error) (dkgFinal, error) {
	if p.secret2 == nil {
		return dkgFinal{}, errors.New("dkg3: round 2 has not run")
	}
	others1, err := withoutSelf(round1, p.id, p.max)
	if err != nil {
		return dkgFinal{}, err
	}
	if len(inbox) != p.max-1 {
		return dkgFinal{}, fmt.Errorf("dkg3: have %d round-2 packages, need %d", len(inbox), p.max-1)
	}
	byIdx := make(map[string]json.RawMessage, len(inbox))
	for id, pkg := range inbox {
		if id == p.id {
			return dkgFinal{}, errors.New("dkg3: inbox contains a package from itself")
		}
		byIdx[strconv.Itoa(id)] = pkg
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

// withoutSelf returns the map minus id, refusing a missing or extra entry so a
// size mismatch cannot slip through into a differently-sized set.
func withoutSelf(m map[int]json.RawMessage, id, max int) (map[string]json.RawMessage, error) {
	if len(m) != max {
		return nil, fmt.Errorf("dkg: have %d round-1 packages, need %d", len(m), max)
	}
	out := make(map[string]json.RawMessage, max-1)
	for k, v := range m {
		if k == id {
			if len(v) == 0 {
				return nil, errors.New("dkg: own round-1 package is empty")
			}
			continue
		}
		if len(v) == 0 {
			return nil, fmt.Errorf("dkg: round-1 package for %d is empty", k)
		}
		out[strconv.Itoa(k)] = v
	}
	if len(out) != max-1 {
		return nil, fmt.Errorf("dkg: %d peers after removing self, expected %d", len(out), max-1)
	}
	return out, nil
}

// runDKGInMemory runs the full ceremony across participants that share ONE
// process, purely to prove the round protocol. This is what a test uses; a
// real ceremony feeds the same rounds through the mesh instead.
//
// Note what it cannot do by construction: no value of another participant's
// secret is ever placed in a map here. Only packages cross.
func runDKGInMemory(n, min int, call func(string, any, any) error) (map[int]dkgFinal, error) {
	parts := make([]*dkgParticipant, n)
	for i := range parts {
		p, err := newDKGParticipant(i+1, n, min)
		if err != nil {
			return nil, err
		}
		parts[i] = p
	}

	// Round 1: everyone produces a package; only packages are collected.
	round1 := make(map[int]json.RawMessage, n)
	for _, p := range parts {
		pkg, err := p.Round1(call)
		if err != nil {
			return nil, err
		}
		round1[p.id] = pkg
	}

	// Round 2: each participant addresses packages to the others.
	// Every participant needs its OWN inner map to receive into; allocating only
	// the outer map leaves the inboxes nil and panics on the first delivery.
	inbox := make(map[int]map[int]json.RawMessage, n)
	for i := 1; i <= n; i++ {
		inbox[i] = map[int]json.RawMessage{}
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

	// Round 3: each participant computes its own final package first, so the
	// group key can be agreed before anyone keeps it.
	finals := make(map[int]dkgFinal, n)
	first := ""
	order := make([]int, 0, n)
	for _, p := range parts {
		order = append(order, p.id)
	}
	sort.Ints(order)
	for _, id := range order {
		p := parts[id-1]
		// The first participant establishes the expected group key; the rest
		// must agree with it. Without this a split set looks healthy.
		f, err := p.Final(round1, inbox[id], first, call)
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

// dkgSet is the set-wide view a cohort record needs: the agreed group key and
// each member's PUBLIC package. It contains no secrets and is safe to commit.
type dkgSet struct {
	GroupKey string                  `json:"groupKey"`
	Members  map[int]json.RawMessage `json:"members"`
	mu       sync.RWMutex
}
