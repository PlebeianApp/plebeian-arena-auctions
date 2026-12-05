package main

// THE REMOVAL-ONLY ORPHAN PREDICATE (spec §1 ITEM 4;
// DESIGN-membership-fact.md §4.6, §6.4).
//
// ⛔ ADDITION IS NEVER GATED, AND THIS FILE MUST NEVER BE WIRED INTO IT.
// The owner's ruling is the reason the rule below exists at all, and the reason
// it is REMOVAL-ONLY:
//
//	"Let's say that we have an auction for 30 days. If we had to wait until the
//	 end of those 30 days in order to add a new member to the validator group,
//	 then the chain cannot start any new auctions that are 30 days long in that
//	 same window ... I expect that the old auctions can continue running
//	 alongside the new ones, and there is an overlap period. So all new auctions
//	 are with the new one and the old auctions are with the old one."
//
// Adding a cohort DOES NOT TOUCH any existing cohort's key, so no escrow is
// orphaned and there is nothing to refuse (DESIGN-membership-fact.md:248),
// ":250 -- "Addition: the orphan check is not a precondition -- nothing moves").
// The overlap -- two cohorts live at once, a superseded cohort settling its own
// escrows under its own key while new lots bind to the new one -- is the NORMAL
// state, not an exception. An implementation that refuses an ADDITION while an
// escrow is unsettled is the exact defect Item 4 exists to prevent.
//
// NO LIVE CALL SITE. Removal is a FUTURE fact kind with its own rules
// (DESIGN-membership-fact.md:169, ":330 -- "Removal needs its own fact kind and
// its own rules"). Nothing in this tree calls removalOrphansEscrow: it is
// written here, unit-tested against hand-built state (cohort_item4_test.go),
// and left for the removal kind to call. This is stated rather than implied --
// a reader must not find a guard here and assume some live path consults it.

import (
	"errors"
	"fmt"
	"sort"
)

// ErrMembershipOrphansEscrow is the refusal for a membership change that would
// REMOVE a cohort while a committed escrow still needs that cohort's key to
// settle. Error name per DESIGN-membership-fact.md:251.
//
// It is NOT the below-threshold refusal. A removal that would leave a live
// cohort under its own threshold is a SEPARATE rule with a SEPARATE name
// (ErrMembershipBelowThreshold, DESIGN-membership-fact.md:257-259): such a
// cohort can never sign again (frost/src/main.rs:108-110), so its escrows are
// stuck on the refund branch. The two must not be collapsed, and neither gates
// an addition.
var ErrMembershipOrphansEscrow = errors.New("membership_orphans_escrow")

// removalOrphansEscrow reports whether removing the cohort named by cohortID --
// a removal fact is a future kind; see the package comment for why nothing calls
// this -- would leave a committed escrow with no key to settle under.
//
// IT TAKES AN ID, NOT A COHORT VALUE, AND RESOLVES THE ID ITSELF. A caller-built
// Cohort is not an identity: Params.legacyCohort() returns ID "cohort-1" but the
// CURRENT GroupKey, so after a repoint it describes cohort-1 with the NEW
// cohort's key. Trusting that value made this predicate answer "safe to remove"
// for a cohort that in fact held a leading escrow -- settlement would have used
// the stored cohort-1 on its own key, and the removal would have stranded the
// funds. Resolving Params.CohortByID here makes the caller's only input a durable
// handle the chain itself stamped; there is no way to hand the predicate a
// cohort that is not the one settlement will use.
//
// nil means "safe to remove". Any other value is ErrMembershipOrphansEscrow,
// wrapped so the refusal NAMES the bid whose escrow would strand. A removal that
// names no cohort, an id the chain does not have, or a cohort with no group key
// is refused with ErrMembershipUnknownCohort -- the same name the removal
// applier uses -- rather than answered "safe".
//
// IT READS COMMITTED STATE AND NOTHING ELSE. That is not an optimisation, it is
// the correctness condition. The real completion record is the executor's
// NODE-LOCAL journal (settlement_execute.go:559-587, `settlementJournal`;
// appended at ":488-491, loaded at ":587-603). A refusal computed from it would
// be a function of which node asked: two validators with different journals
// would accept and refuse the same removal, and a Code-2 rejection that differs
// between validators is a consensus split. The journal is deliberately NOT read
// here -- the signature cannot even see it. The inputs are State.Bids (committed),
// Bid.Proofs (committed), Bid.Cohort (committed) and Params.Cohorts (committed,
// the cohorts available to resolve the named id against), so the answer is a
// pure function of committed facts and is identical on every validator.
//
// IT IS CONSERVATIVE, AND THAT IS THE POINT. escrowProvablyMoved is the single
// place that says what committed state can PROVE about a move; it proves
// nothing today, so every escrow bound to c refuses the removal. A conservative
// predicate can only ever refuse a REMOVAL, so a false positive costs a delayed
// removal -- never a stranded escrow. The asymmetry is the whole argument: the
// escrow is somebody's money, and the removal can wait.
//
// DETERMINISM IS PART OF THE CONTRACT, NOT A NICETY. The refusal text becomes
// hashed state: FinalizeBlock records it as Rejection.Reason, appends it to
// State.Rejections, and canonical() marshals all of State. A text that named
// "whichever binding bid Go's randomised map iteration yielded first" would
// therefore give two validators different app hashes for the same block -- the
// consensus split this file exists to prevent. So the bids are visited in
// SORTED id order and the refusal names the first binding one. The decision was
// already order-independent (an OR); now the bytes are too.
//
// The id is resolved HERE, by CohortByID, and never taken from the caller. When
// no cohort has been materialised the only candidate is the legacy set and the
// top-level fields unambiguously describe it -- the same rule ResolveBidCohort
// applies (app.go:225-227) -- so legacyCohortID resolves to legacyCohort() only
// while Params.Cohorts is empty. After a repoint the entry exists and is used.
func (s *State) removalOrphansEscrow(cohortID string) error {
	c, err := s.removalCohort(cohortID)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(s.Bids))
	for id := range s.Bids {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		b := s.Bids[id]
		if b == nil || escrowProvablyMoved(b) {
			continue
		}
		bound, err := bidBindsCohort(s.Params, b, c)
		if err != nil {
			// FAIL CLOSED. The bid cannot be placed, so the predicate cannot
			// prove it is NOT bound to the cohort being removed. Answering
			// "safe" here is the fail-open direction: it risks stranded funds.
			return fmt.Errorf("%w: refusing to remove cohort %s because bid %s cannot be placed: %w",
				ErrMembershipOrphansEscrow, c.ID, shortHex(id), err)
		}
		if !bound {
			continue
		}
		return fmt.Errorf("%w: removing cohort %s would strand the escrow of bid %s (status %q)",
			ErrMembershipOrphansEscrow, c.ID, shortHex(id), b.Status)
	}
	return nil
}

// removalCohort resolves the cohort a removal names, or refuses by name.
//
// A zero id is not "the current cohort": there is no default. An id absent from
// Params.Cohorts is refused with ErrMembershipUnknownCohort rather than being
// answered "safe" -- the applier refuses the same id before it acts, and a
// predicate that guessed would be deciding about a cohort settlement cannot
// use. A cohort with no group key is refused too: no escrow can be attributed
// to an empty key, so the "no escrow" answer would be unproven.
func (s *State) removalCohort(cohortID string) (Cohort, error) {
	if cohortID == "" {
		return Cohort{}, fmt.Errorf("%w: a removal must name the cohort it removes", ErrMembershipUnknownCohort)
	}
	c, ok := s.Params.CohortByID(cohortID)
	if !ok && len(s.Params.Cohorts) == 0 && cohortID == legacyCohortID {
		c, ok = s.Params.legacyCohort(), true
	}
	if !ok {
		return Cohort{}, fmt.Errorf("%w: no cohort %q", ErrMembershipUnknownCohort, cohortID)
	}
	if groupKeyX(c.GroupKey) == "" {
		return Cohort{}, fmt.Errorf("%w: cohort %q has no group key, so no escrow can be attributed to it",
			ErrMembershipUnknownCohort, cohortID)
	}
	return c, nil
}

// escrowProvablyMoved reports whether COMMITTED state proves that a bid's
// escrow has already left its cohort's key, so that removing that cohort could
// no longer strand it.
//
// IT IS ALWAYS FALSE TODAY, ON PURPOSE, AND THAT IS THE WHOLE HONESTY OF THE
// RULE. The chain commits an outcome, not a swap: "The chain does not move
// escrow and does not record the swap: it commits the outcome ... Completion is
// tracked at the executor; the chain holds no settlement end-state"
// (settle.go:17-24). So no committed status proves a move:
//
//   - leading -- still in play; it may win (settle) or be outbid (refund);
//   - won     -- the settle is due and is signed under the cohort's key;
//   - outbid / lost / void -- the refund is due and is signed under it too
//     (settle.go:37-39, ":47-50: the push-settlement path signs refunds as well
//     as settles).
//
// An empty or unrecognised status is not a proof either, and the conservative
// reading is the one that refuses.
//
// The function exists so the conservative rule is stated ONCE, in one place,
// and can be tightened the day committed state carries an end-state -- never to
// the node-local journal, which is not authority (see removalOrphansEscrow).
func escrowProvablyMoved(*Bid) bool { return false }

// bidBindsCohort reports whether a committed bid's escrow is bound to c, and
// FAILS CLOSED when the bid cannot be placed at all: the second result is a
// named refusal (ErrMembershipUnknownCohort) rather than "false, so not bound".
//
// THE RECORDED COHORT ID WINS. Item 1's precedence rule makes the id the
// durable handle the chain stamped at admission (app.go, applyBid), and it
// survives a repoint; a bid whose id is absent must never be re-attributed to
// whichever set the top-level fields happen to describe now. A non-empty id the
// chain does not have is therefore a REFUSAL: without that check the comparison
// below simply returned false and the predicate answered "safe" about an escrow
// it could not locate.
//
// ONLY WHEN THE BID CARRIES NO ID is the binding read from the bid's own
// committed `pubkeys` tag, compared X-ONLY -- the same source and the same
// comparison ResolveBidCohort uses (app.go; groupKeyX, frost.go:190-196). The
// parity byte is not part of the group identity, so a 02- and a 03-prefixed
// encoding of one point are one group (rationale at sigall.go:615-618). A bid
// with no tag, a tag naming no cohort on a cohort-bearing chain, or a tag
// naming no group on a cohort-less chain is a REFUSAL for the same reason: the
// predicate cannot prove it is unbound, so it must not say the removal is safe.
func bidBindsCohort(p Params, b *Bid, c Cohort) (bool, error) {
	if b == nil {
		return false, nil
	}
	if b.Cohort != "" {
		if _, ok := p.CohortByID(b.Cohort); !ok {
			return false, fmt.Errorf("%w: bid %s records cohort %q, which the chain does not have",
				ErrMembershipUnknownCohort, shortHex(b.ID), b.Cohort)
		}
		return b.Cohort == c.ID, nil
	}
	key := pubkeysTagOf(b.Proofs)
	if key == "" {
		return false, fmt.Errorf("%w: bid %s carries neither a cohort id nor a usable pubkeys tag",
			ErrMembershipUnknownCohort, shortHex(b.ID))
	}
	if len(p.Cohorts) == 0 {
		if groupKeyX(key) != groupKeyX(p.GroupKey) {
			return false, fmt.Errorf("%w: the pubkeys tag of bid %s names no group this chain has",
				ErrMembershipUnknownCohort, shortHex(b.ID))
		}
	} else if _, ok := p.CohortByGroupKey(key); !ok {
		return false, fmt.Errorf("%w: the pubkeys tag of bid %s names no cohort this chain has",
			ErrMembershipUnknownCohort, shortHex(b.ID))
	}
	cx := groupKeyX(c.GroupKey)
	if cx == "" {
		return false, fmt.Errorf("%w: cohort %q has no group key", ErrMembershipUnknownCohort, c.ID)
	}
	return groupKeyX(key) == cx, nil
}
