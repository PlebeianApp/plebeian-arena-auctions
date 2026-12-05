package main

// Audit follow-ups for Item 5 (FIX BRIEF 6). These are the probes the audit
// ran against 9fbc3f7, written so each one fails on that commit:
//
//	FIX 1  a request's roster_pubkey is not the key that signed it, and the
//	       pending row does not name the signer;
//	FIX 2  a retained request is lost when unrelated auction traffic advances
//	       the SHARED cursor the store subscription is anchored to;
//	FIX 3  a 4 MiB request is accepted, retention has no cap and no TTL;
//	FIX 4  a corrected approval is shadowed by the typo'd one it replaces;
//	FIX 7  the pending list depends on the ORDER the events arrive in.
//
// The error-name assertions carry BOTH a string check and errors.Is: the
// string check is what produced the pre-fix failure (these tests had to compile
// on 9fbc3f7, before the named errors existed), and errors.Is is what pins the
// identifier in the committed tree. joinrequest_gates_test.go asserts the other
// identifiers added with the fix, where a compile-only failure was the only
// pre-fix evidence and a mutation probe is the honest substitute.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/nbd-wtf/go-nostr"
)

// typoApproval builds an approval whose request_id is right but whose
// request_hash is a well-formed WRONG value -- the hand-signing mistake the
// runbook expects, because the operator types the hash by hand.
func typoApproval(t *testing.T, sk *btcec.PrivateKey, request *JoinRequest, approver string, at int64) Event {
	t.Helper()
	return wrongHashApproval(t, sk, request, approver, at, strings.Repeat("ab", 32))
}

// wrongHashApproval is typoApproval with a chosen wrong hash, so a test can
// give one approver TWO invalid candidates with different refusal reasons --
// the shape whose reported reason used to depend on arrival order.
func wrongHashApproval(t *testing.T, sk *btcec.PrivateKey, request *JoinRequest, approver string, at int64, hash string) Event {
	t.Helper()
	c := JoinApprovalContent{
		Schema:      JoinApproveSchema,
		RequestID:   request.ID,
		RequestHash: hash,
		Approver:    approver,
		At:          at,
	}
	if !lowerHex(c.RequestHash, 64) {
		t.Fatalf("fixture hash %q is not 64 lowercase hex", c.RequestHash)
	}
	if c.RequestHash == request.RequestHash() {
		t.Fatal("the typo fixture accidentally hashes the request correctly")
	}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := SignEvent(sk, KindJoinApprove, string(body), nil, at)
	if err != nil {
		t.Fatal(err)
	}
	return *ev
}

// ---------------------------------------------------------------------------
// FIX 1 -- the request's named roster key must be the key that signed it.

// The audit's probe: an event signed by 9014d433… whose content names roster
// pubkey 94c52b7c… was ACCEPTED, so any key could open a round on behalf of
// any roster identity. The signature is the only authority; the content's
// roster_pubkey is a claim the signer chooses (LESSONS §1, fourth instance).
func TestItem5JoinRequestKeyMustBeTheSigner(t *testing.T) {
	j := newJoinFixture(t)
	otherSk, otherPub := newNostrKey(t)
	forged := signedJoinRequest(t, otherSk, j.joiner, j.npub, tNow)
	if forged.Pubkey != otherPub {
		t.Fatalf("fixture: signer = %s, want %s", forged.Pubkey, otherPub)
	}
	if forged.Pubkey == j.joiner {
		t.Fatal("fixture: the forged request's signer is the roster key it names")
	}

	req, err := ParseJoinRequest(forged)
	if err == nil {
		t.Fatalf("ACCEPTED a join request signed by %s that names roster key %s (id %s): "+
			"any key can open a round on behalf of any roster identity", forged.Pubkey, j.joiner, req.ID)
	}
	if !strings.Contains(err.Error(), "join_request_key_mismatch") || !errors.Is(err, ErrJoinRequestKeyMismatch) {
		t.Fatalf("refused, but not by the named error ErrJoinRequestKeyMismatch: %v", err)
	}
	if req != nil {
		t.Fatalf("a refused request was still returned: %+v", req)
	}

	// The observer goes through the same parser, so the forged request must not
	// reach the store either.
	observer, err := NewObserver(ObserverConfig{URL: "ws://forged.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	observer.HandleForTest(context.Background(), nostrEvent(t, forged))
	if n := len(observer.StoredEvents()); n != 0 {
		t.Fatalf("the observer retained %d forged requests", n)
	}

	// And the honest request -- signed by the key it names -- still parses.
	if _, err := ParseJoinRequest(&j.request.Event); err != nil {
		t.Fatalf("the honest request is refused after the binding: %v", err)
	}
}

// Even when the two agree by construction, the operator must be able to SEE
// who asked: PendingJoin carries no signer field today, so the row shows only
// the content's claim.
func TestItem5PendingRowNamesTheSigner(t *testing.T) {
	j := newJoinFixture(t)
	rows := PendingJoins([]Event{j.request.Event}, j.state.Params)
	if len(rows) != 1 {
		t.Fatalf("pending rows = %d, want 1", len(rows))
	}
	raw := jsonBytes(t, rows[0])
	var row map[string]any
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	if got, _ := row["signer"].(string); got != j.joiner {
		t.Fatalf("the pending row does not name the event's signer %s: %s", j.joiner, raw)
	}
}

// ---------------------------------------------------------------------------
// FIX 2 -- a restart must not lose a request because auction traffic moved the
// shared cursor past it.

// The audit's probe, with its numbers: a request retained at 1800000000, an
// auction create committing at 1800000600, then a restart. The store kinds used
// to be anchored to the SHARED cursor, so the restart asked from 1800000599 --
// 599 s AFTER the request -- and the retained row was gone. The node must
// re-read the join kinds from a window that covers every request it could still
// hold, independently of auction traffic.
func TestItem5RestartKeepsARetainedRequest(t *testing.T) {
	j := newJoinFixture(t)
	const requestAt = int64(1_800_000_000)
	const trafficAt = requestAt + 600
	const relayURL = "ws://restart.example"

	request, err := BuildJoinRequestEvent(j.joinerSk, j.joiner, j.npub, requestAt)
	if err != nil {
		t.Fatal(err)
	}
	requestNostr := nostrEvent(t, request)

	// First run: the request is retained...
	cursor := newFakeCursor()
	first, err := NewObserver(ObserverConfig{
		URL: relayURL, Submitter: NewMemorySubmitter(), Cursor: cursor,
		Logger: quietLogger(), IdleTimeout: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	first.HandleForTest(context.Background(), requestNostr)
	if n := len(first.StoredEvents()); n != 1 {
		t.Fatalf("the first run retained %d requests, want 1", n)
	}

	// ...then an UNRELATED auction create commits and the shared cursor is
	// advanced 600 s past the request (relayobserve.go: settle -> Advance).
	auction := signedCreate(t, nostr.GeneratePrivateKey(), "unrelated traffic", trafficAt)
	if err := cursor.Advance(relayURL, int64(auction.CreatedAt), auction.ID); err != nil {
		t.Fatal(err)
	}

	// Restart, exactly as relayingest.go seeds it: Since comes from the shared
	// cursor, which is now at trafficAt.
	since := time.Unix(trafficAt, 0).UTC()
	second, err := NewObserver(ObserverConfig{
		URL: relayURL, Submitter: NewMemorySubmitter(), Cursor: cursor,
		Logger: quietLogger(), Since: &since, IdleTimeout: -1, ReconnectDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// A relay honours each filter's Since. The seam delivers the request only
	// if the join filter covers it -- i.e. it models the relay faithfully.
	var (
		mu     sync.Mutex
		byKind = map[int]nostr.Filter{}
	)
	second.connect = func(_ context.Context, _ string, filters nostr.Filters) (*relaySubscription, error) {
		sub := fakeSubscription()
		mu.Lock()
		for _, f := range filters {
			byKind[f.Kinds[0]] = f
			if f.Kinds[0] == KindJoinRequest && f.Since != nil && int64(*f.Since) <= requestAt {
				sub.Events <- requestNostr
			}
		}
		mu.Unlock()
		return sub, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = second.Run(ctx) }()
	waitFor(t, 4*time.Second, func() bool { return second.Subscribed() }, "the restarted observer to subscribe")

	mu.Lock()
	joinFilter, haveJoin := byKind[KindJoinRequest]
	auctionFilter, haveAuction := byKind[KindCreate]
	mu.Unlock()
	if !haveJoin || !haveAuction {
		t.Fatalf("the restart subscription omits kinds: join=%v auction=%v", haveJoin, haveAuction)
	}
	if joinFilter.Since == nil {
		t.Fatal("the join filter asks from the beginning; want the store's own window")
	}
	if got := int64(*joinFilter.Since); got > requestAt {
		t.Fatalf("LOST: the restart window for the join kinds starts %d s AFTER the retained request at %d",
			got-requestAt, requestAt)
	}
	// The auction kinds still resume from the shared cursor: the fix is the
	// store kinds' OWN anchor, not a change to the auction cursor.
	if auctionFilter.Since == nil || int64(*auctionFilter.Since) != trafficAt-1 {
		t.Fatalf("the auction filter asked from %v, want the shared cursor %d", auctionFilter.Since, trafficAt-1)
	}
	waitFor(t, 4*time.Second, func() bool { return len(second.StoredEvents()) == 1 },
		"the replayed request to be retained after the restart")
	if got := second.StoredEvents()[0].ID; got != request.ID {
		t.Fatalf("restored request %s, want %s", got, request.ID)
	}
}

// ---------------------------------------------------------------------------
// FIX 3 -- content size, retention cap and TTL.

// The audit's probe: a 4 MiB request was ACCEPTED and retained by every
// validator, by any stranger, forever. Content length is attacker-controlled
// (unknown JSON fields are ignored), so it must be bounded by name before the
// content is parsed.
func TestItem5OversizeJoinContentIsRefused(t *testing.T) {
	j := newJoinFixture(t)
	huge := strings.Repeat("a", 4<<20)

	requestBody, err := json.Marshal(map[string]any{
		"schema": JoinRequestSchema, "roster_pubkey": j.joiner,
		"fips_pubkey": j.npub, "at": tNow, "pad": huge,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(requestBody) < 4<<20 {
		t.Fatalf("fixture request is only %d bytes", len(requestBody))
	}
	request, err := SignEvent(j.joinerSk, KindJoinRequest, string(requestBody), nil, tNow)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJoinRequest(request)
	if err == nil {
		t.Fatalf("ACCEPTED a %d-byte join request: content size is attacker-controlled and unbounded", len(request.Content))
	}
	if !strings.Contains(err.Error(), "join_content_too_large") || !errors.Is(err, ErrJoinContentTooLarge) {
		t.Fatalf("refused, but not by the named size error ErrJoinContentTooLarge: %v", err)
	}
	if parsed != nil {
		t.Fatalf("an oversize request was returned anyway: %+v", parsed)
	}

	// The approval is the same surface: the audit's probe retained a 2 MiB one.
	approvalBody, err := json.Marshal(map[string]any{
		"schema": JoinApproveSchema, "request_id": j.request.ID,
		"request_hash": j.request.RequestHash(), "approver": j.roster[0].Pubkey,
		"at": tNow, "pad": strings.Repeat("b", 2<<20),
	})
	if err != nil {
		t.Fatal(err)
	}
	approval, err := SignEvent(j.keys[j.roster[0].Pubkey], KindJoinApprove, string(approvalBody), nil, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJoinApproval(approval); err == nil {
		t.Fatalf("ACCEPTED a %d-byte approval", len(approval.Content))
	} else if !strings.Contains(err.Error(), "join_content_too_large") || !errors.Is(err, ErrJoinContentTooLarge) {
		t.Fatalf("oversize approval refused, but not by name ErrJoinContentTooLarge: %v", err)
	}
}

// Unbounded retention: one signed event costs one unit of permanent heap on
// every validator. 2000 distinct requests must not all be held. The bound is
// spelled as a NUMERIC ceiling here (the constant did not exist when this test
// was written); the committed assertion compares against joinStoreMaxEvents.
func TestItem5RetentionIsCapped(t *testing.T) {
	sk, pub := newNostrKey(t)
	npub := testNpub(t)
	observer, err := NewObserver(ObserverConfig{URL: "ws://cap.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Unix() - 3600
	for i := 0; i < 2000; i++ {
		ev, err := BuildJoinRequestEvent(sk, pub, npub, base+int64(i))
		if err != nil {
			t.Fatal(err)
		}
		observer.HandleForTest(context.Background(), nostrEvent(t, ev))
	}
	stored := observer.StoredEvents()
	if len(stored) > 512 {
		t.Fatalf("the store retained %d events with no cap: unbounded, unauthenticated retention", len(stored))
	}
	// Eviction is by (created_at, id), oldest first, so it is deterministic and
	// drops the request least likely to still be actionable.
	for _, ev := range stored {
		if ev.CreatedAt < base+int64(2000-len(stored)) {
			t.Fatalf("the cap kept %d at %d while it evicted newer traffic", ev.CreatedAt, base+int64(2000-len(stored)))
		}
	}
}

// A request older than the TTL is an operator view that no longer reflects a
// round anyone can act on; it must not sit in memory forever.
func TestItem5RetentionHasATTL(t *testing.T) {
	sk, pub := newNostrKey(t)
	npub := testNpub(t)
	observer, err := NewObserver(ObserverConfig{URL: "ws://ttl.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	old, err := BuildJoinRequestEvent(sk, pub, npub, now-48*3600)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := BuildJoinRequestEvent(sk, pub, npub, now-3600)
	if err != nil {
		t.Fatal(err)
	}
	observer.HandleForTest(context.Background(), nostrEvent(t, old))
	observer.HandleForTest(context.Background(), nostrEvent(t, fresh))

	stored := observer.StoredEvents()
	if len(stored) != 1 || stored[0].ID != fresh.ID {
		t.Fatalf("retained %d events; a 48 h old request must be dropped by the TTL, the fresh one kept", len(stored))
	}
}

// ---------------------------------------------------------------------------
// FIX 4 -- a corrected approval must not stay shadowed by the typo'd one.

// The runbook requires hand-signing the approval content, so a mistyped
// request_hash is expected. Publishing the correction used to do nothing: the
// first (oldest) approval per approver won, so the row reported Rejected
// forever. Prefer a VALID approval; the recovery must actually work.
func TestItem5CorrectedApprovalSupersedesTheTypo(t *testing.T) {
	j := newJoinFixture(t)
	approver := j.roster[0].Pubkey
	typo := typoApproval(t, j.keys[approver], j.request, approver, tNow+1)
	_, corrected := j.approval(t, approver, tNow+2)
	if typo.CreatedAt >= corrected.CreatedAt {
		t.Fatal("fixture: the correction must be newer than the typo")
	}

	for _, order := range [][]Event{{typo, corrected}, {corrected, typo}} {
		seen := append([]Event{j.request.Event}, order...)
		rows := PendingJoins(seen, j.state.Params)
		if len(rows) != 1 {
			t.Fatalf("pending rows = %d, want 1", len(rows))
		}
		row := rows[0]
		if len(row.Rejected) != 0 {
			t.Fatalf("the typo'd approval still shadows the correction: rejected=%+v approvals=%+v", row.Rejected, row.Approvals)
		}
		if len(row.Approvals) != 1 || row.Approvals[0].Approver != approver {
			t.Fatalf("the correction was not counted: approvals=%+v", row.Approvals)
		}
		for _, missing := range row.Missing {
			if missing == approver {
				t.Fatalf("a valid approval is still reported missing: %+v", row.Missing)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// FIX 7 -- the pending list is a function of the event SET, not the sequence.

// The audit's probe: the same three events in two slice orders produced
// different JSON (one Approved, one Rejected with the mismatch reason). The
// production caller normalises order today, so it is latent -- but
// Rejection.Reason-shaped strings escape into an operator view, and a view that
// depends on arrival order is not a pure function (LESSONS §2).
func TestItem5PendingViewIsAFunctionOfTheSet(t *testing.T) {
	j := newJoinFixture(t)
	approver := j.roster[0].Pubkey
	other := j.roster[1].Pubkey
	typo := typoApproval(t, j.keys[approver], j.request, approver, tNow+1)
	_, corrected := j.approval(t, approver, tNow+2)
	// A second approver with TWO invalid candidates whose reasons differ: the
	// reported reason must be the fixed-order first (oldest), not whichever the
	// slice happened to deliver.
	typoA := wrongHashApproval(t, j.keys[other], j.request, other, tNow+3, strings.Repeat("ab", 32))
	typoB := wrongHashApproval(t, j.keys[other], j.request, other, tNow+4, strings.Repeat("cd", 32))

	events := []Event{j.request.Event, typo, corrected, typoA, typoB}
	orders := [][]Event{
		{events[0], events[1], events[2], events[3], events[4]},
		{events[4], events[3], events[2], events[1], events[0]},
		{events[2], events[0], events[4], events[1], events[3]},
	}
	want := jsonBytes(t, PendingJoins(orders[0], j.state.Params))
	for i, order := range orders {
		got := jsonBytes(t, PendingJoins(order, j.state.Params))
		if !bytes.Equal(got, want) {
			t.Fatalf("order %d yields different JSON (the view depends on event sequence, not the set):\n set   %s\n order %s", i, want, got)
		}
	}
	for i, order := range orders {
		// And every order must agree with the best candidate: the valid
		// approval wins for the first approver; the second's two invalids
		// report ONE deterministic refusal.
		rows := PendingJoins(order, j.state.Params)
		if len(rows) != 1 || len(rows[0].Approvals) != 1 || len(rows[0].Rejected) != 1 {
			t.Fatalf("order %d did not prefer the valid approval and collapse the invalids: %+v", i, rows)
		}
		if rows[0].Approvals[0].Approver != approver || rows[0].Rejected[0].Approver != other {
			t.Fatalf("order %d attributed the votes wrongly: %+v", i, rows[0])
		}
		if !strings.Contains(rows[0].Rejected[0].Reason, strings.Repeat("ab", 32)) {
			t.Fatalf("order %d reported a different refusal reason than the oldest candidate's: %s", i, rows[0].Rejected[0].Reason)
		}
	}
	// The approvals list itself must be sorted, not map-ordered.
	rows := PendingJoins(orders[1], j.state.Params)
	var approvers []string
	for _, a := range rows[0].Approvals {
		approvers = append(approvers, a.Approver)
	}
	if !sort.StringsAreSorted(approvers) {
		t.Fatalf("approvals are not in a deterministic order: %v", approvers)
	}
}

// ---------------------------------------------------------------------------
// NIT -- the npub decoder accepts any 32 bytes, not a curve point.

// FIPS identity keys are secp256k1 (the daemon links libsecp256k1 and signs
// BIP-340 schnorr), and an npub carries the x-only key. A 32-byte value that is
// not an x-coordinate is a typo or a fabricated key; refusing it here is what
// stops it reaching /etc/fips/peers.allow, where fipsctl would reject it hours
// later with no link back to the request.
func TestItem5FIPSPubkeyMustBeACurvePoint(t *testing.T) {
	raw := make([]byte, 32)
	raw[0] = 0x01 // x = 2^248: not the x-coordinate of any secp256k1 point
	if _, err := schnorr.ParsePubKey(raw); err == nil {
		t.Fatal("fixture: this x-coordinate is a valid curve point")
	}
	npub, err := EncodeFIPSPubkey(raw)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeFIPSPubkey(npub)
	if err == nil {
		t.Fatalf("accepted an npub whose 32 bytes are not a secp256k1 x-only point: %s", npub)
	}
	if !strings.Contains(err.Error(), "join_bad_fips_pubkey") {
		t.Fatalf("refused, but not by the named error: %v", err)
	}
	if parsed != nil {
		t.Fatal("a refused npub still returned bytes")
	}
	// A real key still round-trips.
	sk, _ := newNostrKey(t)
	real, err := EncodeFIPSPubkey(sk.PubKey().SerializeCompressed()[1:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeFIPSPubkey(real); err != nil {
		t.Fatalf("a real npub is refused: %v", err)
	}
}
