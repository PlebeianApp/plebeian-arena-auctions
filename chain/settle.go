package main

// Push settlement (ADR 0009, v0.5.0; 2-of-2 rework, spec §4/§5; settlement
// record removed, ADR 0012). The validators move escrows themselves the moment
// a block makes a move due, instead of waiting for the bidder's or seller's
// browser to ask:
//
//	refund  an outbid, lost or late (void) bid goes back to the bidder's
//	        wallet key, via the bidder's own pre-signed refund template;
//	settle  the winning bid of a closed lot goes to the seller's wallet key,
//	        via the bidder's own pre-signed settle template.
//
// There is no relock and no expiry: under the 2-of-2 lock a re-lock to the
// committee key would hand the committee a spendable output (spec §4), and a
// long lock freezes only the bidder's own funds (spec §2.3).
//
// The chain does not move escrow and does not record the swap: it commits the
// outcome, and the elected coordinator validator signs the committed template's
// digest, publishing the committee signature as kind 1451. An executor -- the
// facilitator, or the recipient's own wallet -- performs the mint swap. The
// chain cannot verify that swap: a malicious executor cannot forge outputs (the
// bidder pre-signed the only template the committee signs), but it can withhold,
// and the chain cannot distinguish the two. Completion is tracked at the
// executor; the chain holds no settlement end-state.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// outcomeDue says whether bid's committed outcome template is due now, and to
// which key it pays.
//
//	refund  allowed once the bid is outbid, lost or void;
//	settle  allowed once the lot is closed and THIS leg won -- every leg of the
//	        winning position (plan §2.6), not only the leg au.Winner names.
func (s *State) outcomeDue(bid *Bid, outcome string) (string, error) {
	au := s.Auctions[bid.Auction]
	if au == nil {
		return "", errors.New("unknown auction")
	}
	switch outcome {
	case "refund":
		if bid.Status != "outbid" && bid.Status != "lost" && bid.Status != "void" {
			return "", fmt.Errorf("bid is %s, not refundable", bid.Status)
		}
		return bid.Wallet, nil
	case "settle":
		// Every leg of the winning position pays, not just the last one: a
		// winner's position is the sum of their leading legs, and each leg's
		// escrow is a separate SIG_ALL swap into ITS OWN committed template
		// (plan §2.6, §3.1). closeDue promotes exactly those legs to "won", so
		// the status IS the membership test -- au.Winner names only the leg
		// that set the top, and gating on it would strand the others.
		if au.Status != "closed" || bid.Status != "won" {
			return "", errors.New("only a winning leg of a closed auction pays out")
		}
		return au.SellerWallet, nil
	}
	return "", errors.New("outcome must be settle or refund")
}

// v4vLegContext returns, for one stored leg, the bidder's position AFTER that
// leg and the per-row sats the bidder's still-in-force legs BEFORE it already
// paid (R2/R3/R6). Legs are walked in committed order, so a leg's position and
// its alreadyPaid are pure functions of committed facts and agree with what
// admission derived for the same leg. A leg the lot never promoted (outbid,
// lost, void) has dropped out of the position and pays nothing toward it.
func (s *State) v4vLegContext(au *Auction, bid *Bid) (int64, map[string]int64) {
	var position int64
	paid := map[string]int64{}
	for _, id := range au.Bids {
		b := s.Bids[id]
		if b == nil || b.Bidder != bid.Bidder || !v4vRowInForce(b.Status) {
			continue
		}
		if id == bid.ID {
			return position + b.Amount, paid
		}
		position += b.Amount
		if b.OutcomeTemplates == nil {
			continue
		}
		for _, out := range b.OutcomeTemplates.Settle.Outputs {
			r, err := sigAllOutputRecipient(out.Secret)
			if err != nil {
				continue
			}
			paid[strings.ToLower(r)] += out.Amount
		}
	}
	return position, paid
}

// settlementDestinations derives, from committed chain state only, the
// destination of each output of a bid's outcome template: one recipient per
// committed V4V split row in order (the seller remainder last) for a settle
// with a split, otherwise the single committed key (the seller payout key for
// settle, the bidder's wallet key for refund). It is the single source the
// signing policy compares against.
//
// The v4v dust floor and the denomination keys come from the bid's OWN cohort's
// mint bundle (terms), never the live top-level fields: the bidder's pre-signed
// template was built against the fee in force when the bid was admitted, so a
// later fee rotation must not re-judge it under a different floor.
func (s *State) settlementDestinations(terms escrowTerms, bid *Bid, outcome string) ([]string, error) {
	au := s.Auctions[bid.Auction]
	if au == nil {
		return nil, errors.New("unknown auction")
	}
	switch outcome {
	case "refund":
		if bid.Wallet == "" {
			return nil, errors.New("bid committed no wallet spend key")
		}
		return []string{bid.Wallet}, nil
	case "settle":
		if len(au.V4VSplit) > 0 {
			position, paid := s.v4vLegContext(au, bid)
			rows, err := splitSats(au.SellerWallet, au.V4VSplit, position, bid.Amount, paid, keysetDustFloor(terms.Mint.InputFeePpk), terms.Mint.Keys)
			if err != nil {
				return nil, fmt.Errorf("sigall settle template: %w", err)
			}
			out := make([]string, 0, len(rows))
			for _, row := range rows {
				out = append(out, row.Recipient)
			}
			return out, nil
		}
		if au.SellerWallet == "" {
			return nil, errors.New("auction committed no seller payout key")
		}
		return []string{au.SellerWallet}, nil
	}
	return nil, errors.New("outcome must be settle or refund")
}

// settlementOutputs turns a bid's committed outcome template into the SignOutput
// list the FROST message and the mint swap are built from: each output's B_ is
// recomputed from the committed secret and opening, so the committee signs
// exactly what the bidder pre-signed and never chooses an output of its own.
//
// Before it returns -- and therefore before any validator signs -- every output
// is held to the SAME strict parser admission uses: the canonical single-key
// P2PK shape, locked to the destination committed on chain for that index, at a
// denomination the mint can sign. A validator never signs a template it would
// not have admitted.
//
// The keyset, the denominations and the dust floor are the bid's OWN cohort's
// (escrowTermsFor), never the live top-level fields: after a repoint those name
// a different cohort, and judging a committed template against them would
// strand the escrow. A bid whose cohort cannot be resolved (unknown, or
// carrying no mint) is refused by name here, before any signature is produced.
func (s *State) settlementOutputs(bid *Bid, outcome string) (sigAllSignedTemplate, []SignOutput, error) {
	template, err := sigAllTemplateNamed(bid.OutcomeTemplates, outcome)
	if err != nil {
		return sigAllSignedTemplate{}, nil, err
	}
	outs, err := sigAllTemplateSignOutputs(template)
	if err != nil {
		return sigAllSignedTemplate{}, nil, err
	}
	if len(outs) == 0 {
		return sigAllSignedTemplate{}, nil, errors.New("committed template has no outputs")
	}
	terms, err := s.Params.escrowTermsFor(bid)
	if err != nil {
		return sigAllSignedTemplate{}, nil, err
	}
	destinations, err := s.settlementDestinations(terms, bid, outcome)
	if err != nil {
		return sigAllSignedTemplate{}, nil, err
	}
	if len(destinations) > 1 && len(destinations) != len(template.Outputs) {
		return sigAllSignedTemplate{}, nil, errors.New("committed v4v split does not match the committed template's outputs")
	}
	for index, out := range template.Outputs {
		if out.ID != terms.Mint.KeysetID {
			return sigAllSignedTemplate{}, nil, fmt.Errorf("sigall %s output %d names keyset %q, not the pinned %q", outcome, index, out.ID, terms.Mint.KeysetID)
		}
		if err := sigAllAmountPinned(out.Amount, terms.Mint); err != nil {
			return sigAllSignedTemplate{}, nil, fmt.Errorf("sigall %s output %d: %w", outcome, index, err)
		}
		dest := destinations[0]
		if len(destinations) > 1 {
			dest = destinations[index]
		}
		if err := strictTemplateOutput(out.Secret, dest); err != nil {
			return sigAllSignedTemplate{}, nil, fmt.Errorf("sigall %s output %d: %w", outcome, index, err)
		}
	}
	return template, outs, nil
}

// dueMove is one escrow whose committed outcome is due now: it names the
// committed outcome template, never any output. The coordinator's signing pass
// consumes it; the chain itself moves nothing.
type dueMove struct {
	Bid     *Bid   `json:"bid"`
	Outcome string `json:"outcome"`
	To      string `json:"to"`
}

// settleWindowSec: escrows of lots closed longer ago than this are left to
// their owners (their pre-signed refund, or the last-resort locktime refund),
// so the due list stays short.
const settleWindowSec = 7 * 24 * 3600

// dueMoves lists every escrow that should move at wall time now, oldest first.
func (s *State) dueMoves(now int64) []dueMove {
	var out []dueMove
	for _, b := range s.Bids {
		au := s.Auctions[b.Auction]
		if au == nil || (au.Status == "closed" && now-au.ClosedAt > settleWindowSec) {
			continue
		}
		for _, outcome := range []string{"refund", "settle"} {
			if to, err := s.outcomeDue(b, outcome); err == nil {
				out = append(out, dueMove{Bid: b, Outcome: outcome, To: to})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bid.Height != out[j].Bid.Height {
			return out[i].Bid.Height < out[j].Bid.Height
		}
		return out[i].Bid.ID < out[j].Bid.ID
	})
	return out
}

func sha256Sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// splitAmount writes n as a sum of the keyset's powers of two (largest first);
// nil when it cannot. The bidder's wallet uses this shape for its templates,
// and the tests use it to build them.
func splitAmount(n int64, keys map[string]string) []int64 {
	var out []int64
	for bit := int64(1) << 62; bit > 0; bit >>= 1 {
		if n&bit == 0 {
			continue
		}
		if _, ok := keys[fmt.Sprint(bit)]; !ok {
			return nil
		}
		out = append(out, bit)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) == 0 {
		return nil
	}
	return out
}
