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

// removalOrphansEscrow reports whether removing the cohort c -- a removal fact
// is a future kind; see the package comment for why nothing calls this -- would
// leave a committed escrow with no key to settle under.
//
// nil means "safe to remove". Any other value is ErrMembershipOrphansEscrow,
// wrapped so the refusal NAMES the bid whose escrow would strand.
//
// IT READS COMMITTED STATE AND NOTHING ELSE. That is not an optimisation, it is
// the correctness condition. The real completion record is the executor's
// NODE-LOCAL journal (settlement_execute.go:559-587, `settlementJournal`;
// appended at ":488-491, loaded at ":587-603). A refusal computed from it would
// be a function of which node asked: two validators with different journals
// would accept and refuse the same removal, and a Code-2 rejection that differs
// between validators is a consensus split. The journal is deliberately NOT read
// here -- the signature cannot even see it. The inputs are State.Bids (committed),
// Bid.Proofs (committed) and Bid.Cohort (committed), so the answer is a pure
// function of committed facts and is identical on every validator.
//
// IT IS CONSERVATIVE, AND THAT IS THE POINT. escrowProvablyMoved is the single
// place that says what committed state can PROVE about a move; it proves
// nothing today, so every escrow bound to c refuses the removal. A conservative
// predicate can only ever refuse a REMOVAL, so a false positive costs a delayed
// removal -- never a stranded escrow. The asymmetry is the whole argument: the
// escrow is somebody's money, and the removal can wait.
//
// The caller resolves the cohort id first. A removal applier must refuse an id
// the chain does not have (ErrMembershipUnknownCohort) before it asks this
// question; keeping that out of here leaves the predicate single-purpose --
// one question ("does this cohort still hold an escrow?"), one refusal.
func (s *State) removalOrphansEscrow(c Cohort) error {
	for _, b := range s.Bids {
		if b == nil || escrowProvablyMoved(b) {
			continue
		}
		if !bidBindsCohort(b, c) {
			continue
		}
		return fmt.Errorf("%w: removing cohort %s would strand the escrow of bid %s (status %q)",
			ErrMembershipOrphansEscrow, c.ID, shortHex(b.ID), b.Status)
	}
	return nil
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

// bidBindsCohort reports whether a committed bid's escrow is bound to c.
//
// THE RECORDED COHORT ID WINS. Item 1's precedence rule makes the id the
// durable handle the chain stamped at admission (app.go, applyBid), and it
// survives a repoint; a bid whose id is absent must never be re-attributed to
// whichever set the top-level fields happen to describe now.
//
// ONLY WHEN THE BID CARRIES NO ID is the binding read from the bid's own
// committed `pubkeys` tag, compared X-ONLY -- the same source and the same
// comparison ResolveBidCohort uses (app.go; groupKeyX, frost.go:190-196). The
// parity byte is not part of the group identity, so a 02- and a 03-prefixed
// encoding of one point are one group (rationale at sigall.go:615-618).
//
// A zero Cohort binds nothing: with no id and no key there is no group to have
// bound to, so the predicate stays silent rather than matching every id-less
// bid. (The removal applier validates the id before it gets here.)
func bidBindsCohort(b *Bid, c Cohort) bool {
	if b == nil {
		return false
	}
	if b.Cohort != "" {
		return b.Cohort == c.ID
	}
	key := pubkeysTagOf(b.Proofs)
	if key == "" {
		return false
	}
	cx := groupKeyX(c.GroupKey)
	return cx != "" && groupKeyX(key) == cx
}
