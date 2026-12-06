package main

// STAGE F — the consensus set, derived from committed state.
//
// THE RULING (2026-12-06, binding): "no such thing as a 'co-signer', every
// participant validator is both a block producer and a transaction signer". A
// design in which an admitted validator gains only a FROST share is wrong, not
// merely incomplete. Before this file the CometBFT validator set was written
// once at genesis (node.go: `GenesisValidator`, power 10) and never changed:
// InitChain returned an empty response and FinalizeBlock set no
// ValidatorUpdates, so a member admitted by a membership fact (kind 1453)
// co-signed verdicts but cast no consensus vote and proposed no block.
//
// THE MECHANISM. CometBFT accepts validator updates ONLY from
// `FinalizeBlockResponse.ValidatorUpdates` (abci/types; state/execution.go
// `updateState` applies them with `UpdateWithChangeSet`, and `Power: 0` deletes).
// This file derives the set the app's committed roster implies and computes the
// exact delta, so:
//
//   - the set is a PURE FUNCTION OF COMMITTED STATE. It is not remembered in a
//     Go map between blocks, so a node restored from a snapshot, a node
//     replaying history from genesis (as a joining node must), and a node that
//     has been running since block 1 all derive the same updates for the same
//     block. Remembering the set in memory would have made the joining node's
//     first replayed fact re-emit the whole set -- a consensus-set change that
//     only one node saw.
//   - the roster (Params.Validators, the FROST/verdict roster) and the
//     consensus set are the SAME identities. There is exactly one place the
//     binding lives -- ValidatorKey.ConsensusPubkey -- and it is inside the app
//     hash. A member of one absent from the other is refused at the gate that
//     could create the divergence (InitChain for genesis, the membership fact
//     for an addition), never papered over here.
//
// POWER. `consensusPower` is 10, the value both genesis producers write
// (`arena init` node.go, and pairValidatorPower in pairgenesis.go, which
// ReceivePairGenesis also *checks*). Equal power = one vote each: with N
// validators a block needs 2/3+1 of N votes, and no member is worth more than
// another. InitChain refuses a genesis whose powers are not this value rather
// than silently mixing weights the app could not reproduce for a joiner.
//
// WHAT A LIVE ADDITION DOES NOT RESTART -- read this before claiming "smooth".
//
//	✅ the CONSENSUS SET: FinalizeBlock's update is applied by CometBFT in the
//	   block that commits the fact (effective at H+2), on every node that
//	   already runs. No node restarts, and the joining node block-syncs from
//	   genesis and replays the fact like any other block.
//	✅ the SIGNING HALF: /frost/* re-loads a share per cohort per request, so a
//	   share written by `arena dkg` after a process started is used with no
//	   restart (frost.go loadShareForCohort; node.go:935 /frost/commit and
//	   node.go:1025 /frost/sign re-load per request).
//	❌ the CLI SUPERVISOR: `arena gateway` sizes its process table AT PROCESS
//	   START (main.go:70-71 `procs [4]`, main.go:250 `for i := range 4`), and
//	   nothing in it reads committed state (`grep committedParams main.go` is
//	   empty). A gateway that was already running therefore does NOT start a
//	   validator added afterwards, and on this base it also starts four slots
//	   regardless of the committed set. Making a single-host dev deployment
//	   widen by itself needs Stage G's derived-size table PLUS a loop that
//	   polls the committed Params (e.g. the local node's /state) and
//	   starts/stops slots to match. On a deployed per-host model each host's
//	   supervisor starts only its own validator, so a joiner's own host starts
//	   it and the founders' hosts need no widening at all.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	abci "github.com/cometbft/cometbft/abci/types"
	cmted25519 "github.com/cometbft/cometbft/crypto/ed25519"
)

// consensusPower is the voting power every validator in the set carries --
// founder and joiner alike. It is the ONE place the number lives: node.go
// writes it into the genesis validator set, pairgenesis.go's pairValidatorPower
// IS this constant (and ReceivePairGenesis checks the genesis against it), and
// genesisConsensusSet refuses a genesis validator whose power is anything else.
// FinalizeBlock emits the same value for a joining validator; a joiner with less
// power would be a second-class validator, which the owner ruled out.
const consensusPower int64 = 10

var (
	// ErrConsensusSetMismatch: the roster and the CometBFT validator set do not
	// name the same identities, or a member that must name a consensus key does
	// not. Refused at the gate that would create the divergence.
	ErrConsensusSetMismatch = errors.New("consensus_set_mismatch")
	// ErrConsensusKeyInvalid: a consensus key is not 64 lowercase hex, is not
	// an ed25519 key, or is carried twice in one set. Two members keyed on one
	// ed25519 key are one consensus vote wearing two roster names.
	ErrConsensusKeyInvalid = errors.New("consensus_key_invalid")
	// ErrConsensusKeyChanged: a membership fact would move an existing member's
	// block-producing key. An addition adds; it does not re-key a validator
	// that is already producing. Re-keying is a separate operation with its own
	// authorisation, and allowing it here would let the submitter of an
	// otherwise-valid addition hand a seat's votes to a key the seat's owner
	// never published.
	ErrConsensusKeyChanged = errors.New("consensus_key_changed")
)

// consensusBinding derives the consensus set implied by a roster. complete
// reports whether EVERY member names a key; set is empty when NONE does.
//
// A PARTIAL binding is an error, never a smaller set: a roster where one
// member has a consensus key and another does not cannot be represented by a
// CometBFT validator set without deciding, silently, that one of them does not
// produce blocks.
func consensusBinding(roster []ValidatorKey) (set map[string]int64, complete bool, err error) {
	if len(roster) == 0 {
		return map[string]int64{}, false, nil
	}
	named := 0
	for _, m := range roster {
		if m.ConsensusPubkey != "" {
			named++
		}
	}
	if named == 0 {
		return map[string]int64{}, false, nil
	}
	if named != len(roster) {
		return nil, false, fmt.Errorf("%w: %d of %d roster members name a consensus key (%s is unnamed)",
			ErrConsensusSetMismatch, named, len(roster), firstUnnamed(roster))
	}
	set = make(map[string]int64, len(roster))
	for _, m := range roster {
		key := strings.ToLower(strings.TrimSpace(m.ConsensusPubkey))
		if !lowerHex(key, 64) {
			return nil, false, fmt.Errorf("%w: member %s names consensus key %q, want 64 lowercase hex",
				ErrConsensusKeyInvalid, shortHex(m.Pubkey), m.ConsensusPubkey)
		}
		if _, dup := set[key]; dup {
			return nil, false, fmt.Errorf("%w: consensus key %s is named by more than one roster member",
				ErrConsensusKeyInvalid, shortHex(key))
		}
		set[key] = consensusPower
	}
	return set, true, nil
}

func firstUnnamed(roster []ValidatorKey) string {
	for _, m := range roster {
		if m.ConsensusPubkey == "" {
			return shortHex(m.Pubkey)
		}
	}
	return ""
}

// consensusSetFromRoster is consensusBinding for callers that only need the
// set.
func consensusSetFromRoster(roster []ValidatorKey) (map[string]int64, error) {
	set, _, err := consensusBinding(roster)
	return set, err
}

// consensusUpdates is the exact delta CometBFT must apply to its validator set
// to match `after`. Keys are visited in SORTED order: the ABCI response is
// logged, stored in the block's FinalizeBlock response and re-served on replay,
// so the byte order of the list is part of what every node must agree on.
//
// An absent key in `after` is a deletion (power 0). Addition is the only
// membership kind that exists (membershipfact.go), but the set arithmetic is
// total so that the consensus set always equals the roster: a fact that drops a
// member from the roster must also drop its vote, or the two surfaces drift.
func consensusUpdates(before, after map[string]int64) []abci.ValidatorUpdate {
	changed := make([]string, 0, len(before)+len(after))
	for key, power := range after {
		if before[key] != power {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changed = append(changed, key)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	out := make([]abci.ValidatorUpdate, 0, len(changed))
	for _, key := range changed {
		raw, err := hex.DecodeString(key)
		if err != nil || len(raw) != cmted25519.PubKeySize {
			// consensusBinding validated every key before it reached this map;
			// a malformed one here is a programming fault, and dropping it
			// would silently leave a roster member without a vote.
			panic(fmt.Sprintf("consensus update for malformed key %q", key))
		}
		out = append(out, abci.ValidatorUpdate{
			Power:       after[key], // 0 when deleted
			PubKeyBytes: raw,
			PubKeyType:  cmted25519.KeyType,
		})
	}
	return out
}

// genesisConsensusSet validates the validator list InitChain was handed and
// returns it keyed by hex. CometBFT's InitChainRequest.Validators is the
// genesis validator set: every key is ed25519, every power positive and exactly
// consensusPower (see the file comment for why the app may not mix weights).
func genesisConsensusSet(req []abci.ValidatorUpdate) (map[string]int64, error) {
	set := make(map[string]int64, len(req))
	for _, v := range req {
		if v.PubKeyType != "" && v.PubKeyType != cmted25519.KeyType {
			return nil, fmt.Errorf("%w: genesis validator uses %q, want %q", ErrConsensusKeyInvalid, v.PubKeyType, cmted25519.KeyType)
		}
		if len(v.PubKeyBytes) != cmted25519.PubKeySize {
			return nil, fmt.Errorf("%w: genesis validator key is %d bytes, want %d", ErrConsensusKeyInvalid, len(v.PubKeyBytes), cmted25519.PubKeySize)
		}
		key := hex.EncodeToString(v.PubKeyBytes)
		if _, dup := set[key]; dup {
			return nil, fmt.Errorf("%w: genesis validator %s is listed twice", ErrConsensusKeyInvalid, shortHex(key))
		}
		if v.Power != consensusPower {
			return nil, fmt.Errorf("%w: genesis validator %s has power %d, want %d (every validator is one vote; the app emits the same power for a joiner)",
				ErrConsensusSetMismatch, shortHex(key), v.Power, consensusPower)
		}
		set[key] = v.Power
	}
	return set, nil
}

// checkGenesisConsensus reconciles the committed app_state roster with the
// genesis validator set InitChain was handed.
//
// THREE CASES, all decided here rather than at the first addition:
//
//  1. the roster names a consensus key for every member (the shape both
//     genesis producers now write): the two sets must be EQUAL. An extra
//     genesis validator is a block producer the chain's own roster does not
//     know; a missing one is a roster member who does not vote. Either is the
//     defect this stage exists to remove, so the node refuses to start rather
//     than run two disagreeing surfaces.
//  2. the roster names none (a genesis written before this field existed): there
//     is nothing to contradict. The app records nothing and the chain runs as
//     it did. A later addition on such a chain may bind keys for the WHOLE new
//     cohort (see checkConsensusBinding) -- the unanimous pre-change approval of
//     the member list, which includes those keys, is the authority for it.
//  3. the roster names some but not all: refused by consensusBinding. A chain
//     in that state cannot say which members produce blocks.
//
// An EMPTY roster (the Stage B minimal `{}` app state) has nothing to reconcile
// and is accepted: such a chain cannot accept a membership fact at all
// (ParseMembershipFact with no roster still needs a signature from a member,
// and checkApprovals requires exactly the roster's approvals -- zero for an
// empty roster), so it cannot acquire a producer it did not start with.
func checkGenesisConsensus(roster []ValidatorKey, req []abci.ValidatorUpdate) error {
	reqSet, err := genesisConsensusSet(req)
	if err != nil {
		return err
	}
	if len(roster) == 0 {
		return nil
	}
	rosterSet, complete, err := consensusBinding(roster)
	if err != nil {
		return err
	}
	if !complete {
		// Case 2: legacy genesis. Nothing was ever bound, so nothing can
		// disagree.
		return nil
	}
	if len(rosterSet) != len(reqSet) {
		return fmt.Errorf("%w: the app_state roster names %d consensus keys, the genesis validator set has %d",
			ErrConsensusSetMismatch, len(rosterSet), len(reqSet))
	}
	for key := range rosterSet {
		if _, ok := reqSet[key]; !ok {
			return fmt.Errorf("%w: roster member %s is not in the genesis validator set", ErrConsensusSetMismatch, shortHex(key))
		}
	}
	for key := range reqSet {
		if _, ok := rosterSet[key]; !ok {
			return fmt.Errorf("%w: genesis validator %s is not named by the app_state roster", ErrConsensusSetMismatch, shortHex(key))
		}
	}
	return nil
}

// checkConsensusBinding is the membership fact's half of the consistency rule,
// evaluated against the PRE-CHANGE roster before anything is applied.
//
//   - once the chain binds consensus keys, every member of the NEW cohort must
//     name one. Otherwise the joiner would hold a FROST share and no vote --
//     the co-signer shape the ruling forbids -- and the consensus set could not
//     be made equal to the roster.
//   - an EXISTING member's key may not move (ErrConsensusKeyChanged). The
//     addition adds a seat; it does not reassign one.
//   - a chain that binds nothing (legacy) may either stay unbound (no
//     consensus change, the pre-Stage-F behaviour) or bind EVERY member in the
//     same fact. A partial migration is refused like any other partial state.
func checkConsensusBinding(c *MembershipFactContent, pre []ValidatorKey) error {
	preSet, preComplete, err := consensusBinding(pre)
	if err != nil {
		return err
	}
	newSet, newComplete, err := consensusBinding(c.Members)
	if err != nil {
		return err
	}
	_ = newSet
	if len(newSet) > 0 && !newComplete {
		return fmt.Errorf("%w: the new cohort names %d consensus keys for %d members",
			ErrConsensusSetMismatch, len(newSet), len(c.Members))
	}
	if !preComplete {
		// Legacy chain: either no binding (unchanged) or a full migration,
		// which the approvals over the member list authorise.
		return nil
	}
	if !newComplete {
		unnamed := firstUnnamed(c.Members)
		return fmt.Errorf("%w: the chain's validators bind %d consensus keys, so every member of the new cohort must name one; %s does not (a member with no key would sign but never produce a block)",
			ErrConsensusSetMismatch, len(preSet), unnamed)
	}
	preByRoster := make(map[string]string, len(pre))
	for _, m := range pre {
		preByRoster[m.Pubkey] = strings.ToLower(strings.TrimSpace(m.ConsensusPubkey))
	}
	for _, m := range c.Members {
		old, ok := preByRoster[m.Pubkey]
		if !ok {
			continue // a new seat: its key is the fact's to introduce
		}
		if now := strings.ToLower(strings.TrimSpace(m.ConsensusPubkey)); now != old {
			return fmt.Errorf("%w: member %s would move from consensus key %s to %s",
				ErrConsensusKeyChanged, shortHex(m.Pubkey), shortHex(old), shortHex(now))
		}
	}
	return nil
}
