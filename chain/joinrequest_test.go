package main

// Item 5 acceptance tests: the join request (kind 1455), the approval round
// (kind 1456) over the relay, and the observer's store-but-never-submit
// category.
//
// The file deliberately references the new types, parsers and error names, so
// the package does not compile until the item lands: that is the "fails before
// the change" evidence for the API half. The behavioural half is pinned by
// mutation probes recorded in the handover report (the observer's store path,
// the probe/relay gate and the pending predicate were each broken on purpose
// and the named test was seen to fail).
//
// What each test proves, against the acceptance list in
// HANDOVER-ITEM-5-join-request.md:
//
//	1. TestItem5ObserverSeesTheRequestAndNeverSubmitsIt,
//	   TestItem5ObserverSubscribesTheStoreKinds,
//	   TestItem5PendingListIsTheObserversViewPlusCommittedFacts
//	2. TestItem5ProposalDoesNotAdmit, TestItem5JoinerCannotSelfAdmit
//	3. TestItem5PartialApprovalSetRefusedByTheFactValidation
//	4. TestItem5CompleteApprovalSetAppliesTheFact
//	5. TestItem5RunbookDocumentsTheACLLoop
//
// Plus the mandatory assertions from the handover: the request carries the
// FIPS npub; neither event carries a secret; the approval is bound to the
// REQUEST's own content; nothing the item emits depends on map order.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/nbd-wtf/go-nostr"
)

// ---------------------------------------------------------------------------
// Fixture helpers: a join request from a stranger, and approvals from the
// fixture's pre-change roster.

// testNpub builds a real bech32 FIPS npub for a fresh 32-byte key, so the
// fixture carries the same shape `fipsctl pub` prints and `fips-allow-peer`
// accepts.
func testNpub(t *testing.T) string {
	t.Helper()
	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := sk.PubKey().SerializeCompressed()[1:] // x-only, 32 bytes
	npub, err := EncodeFIPSPubkey(raw)
	if err != nil {
		t.Fatalf("encode npub: %v", err)
	}
	if !strings.HasPrefix(npub, "npub1") {
		t.Fatalf("encoded npub %q does not start with npub1", npub)
	}
	return npub
}

// joinFixture is the Item 5 world: a legacy chain with a 2-member roster whose
// keys the test holds, a stranger's request, and the relay events that carry
// them.
type joinFixture struct {
	*membershipFixture
	request   *JoinRequest
	npub      string
	rosterPub string
}

func newJoinFixture(t *testing.T) *joinFixture {
	t.Helper()
	f := newMembershipFixture(t)
	npub := testNpub(t)
	ev, err := BuildJoinRequestEvent(f.joinerSk, f.joiner, npub, tNow)
	if err != nil {
		t.Fatalf("build join request: %v", err)
	}
	req, err := ParseJoinRequest(ev)
	if err != nil {
		t.Fatalf("parse the join request we just built: %v", err)
	}
	return &joinFixture{membershipFixture: f, request: req, npub: npub, rosterPub: f.joiner}
}

// approval builds one validator's relay approval of the fixture's request,
// signed with the private key of roster member `pubkey`.
func (j *joinFixture) approval(t *testing.T, pubkey string, at int64) (*JoinApproval, Event) {
	t.Helper()
	sk, ok := j.keys[pubkey]
	if !ok {
		t.Fatalf("no private key held for roster member %s", pubkey)
	}
	ev, err := BuildJoinApprovalEvent(sk, j.request, at)
	if err != nil {
		t.Fatalf("build approval for %s: %v", pubkey, err)
	}
	a, err := ParseJoinApproval(ev)
	if err != nil {
		t.Fatalf("parse the approval we just built: %v", err)
	}
	return a, *ev
}

// allApprovals returns one approval from every pre-change roster member.
func (j *joinFixture) allApprovals(t *testing.T) []Event {
	t.Helper()
	out := make([]Event, 0, len(j.roster))
	for i, m := range j.roster {
		_, ev := j.approval(t, m.Pubkey, tNow+int64(i)+1)
		out = append(out, ev)
	}
	return out
}

// factForRequest is the membership fact for THIS request: it names the request
// id, and -- because the request id is inside the admission digest -- it
// re-signs the approvals AFTER setting it. The Item 2 fixture computes its
// approvals for a content whose request id is its own placeholder, so reusing
// them unchanged would be signing the wrong admission (which is exactly what
// the digest exists to catch).
func (j *joinFixture) factForRequest(t *testing.T, signer *btcec.PrivateKey, mutate func(c *MembershipFactContent)) (*Event, MembershipFactContent) {
	t.Helper()
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	if mutate != nil {
		mutate(&c)
	}
	c.Approvals = j.approvalsFor(t, &c, j.roster...)
	if signer == nil {
		signer = j.keys[j.roster[0].Pubkey]
	}
	ev, err := BuildMembershipFactEvent(signer, c, tNow)
	if err != nil {
		t.Fatalf("build membership fact: %v", err)
	}
	return ev, c
}

func nostrEvent(t *testing.T, ev *Event) *nostr.Event {
	t.Helper()
	converted, err := toNostrEvent(*ev)
	if err != nil {
		t.Fatalf("toNostrEvent: %v", err)
	}
	return converted
}

// signedJoinRequest builds and signs a request CONTENT by hand, bypassing
// BuildJoinRequestEvent's validation. The parser's refusals can only be reached
// with a malformed event, and the point of the builder validating is that one
// cannot be produced the normal way.
func signedJoinRequest(t *testing.T, sk *btcec.PrivateKey, rosterPubkey, fipsPubkey string, at int64) *Event {
	t.Helper()
	// Fixtures are written in the operator's vocabulary (npub) and normalised
	// to the wire's hex, exactly as BuildJoinRequestEvent does. A value that is
	// not an npub is left untouched, so the malformed-field cases still reach
	// the parser as malformed input.
	if hexKey, err := fipsKeyHexFromNpub(fipsPubkey); err == nil {
		fipsPubkey = hexKey
	}
	c := JoinRequestContent{Schema: JoinRequestSchema, RosterPubkey: rosterPubkey, FIPSPubkey: fipsPubkey, At: at}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := SignEvent(sk, KindJoinRequest, string(body), nil, at)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

// ---------------------------------------------------------------------------
// Acceptance 1 — the request is seen by the observer and appears as pending.

// TestItem5RequestCarriesTheFIPSKeyAndNoSecret is the handover's mandatory
// assertion: without the FIPS key the mesh step cannot run, and neither event
// may carry key material. The wire carries the key as 64 lowercase hex; the
// npub the operator was shown is derived from it, not repeated in the content.
func TestItem5RequestCarriesTheFIPSKeyAndNoSecret(t *testing.T) {
	j := newJoinFixture(t)
	if !lowerHex(j.request.FIPSPubkey, 64) {
		t.Fatalf("the request must carry the joiner's FIPS key as 64 lowercase hex: got %q", j.request.FIPSPubkey)
	}
	npub, err := j.request.FIPSNpub()
	if err != nil {
		t.Fatalf("the wire key does not render as an npub: %v", err)
	}
	if npub != j.npub {
		t.Fatalf("the request's key renders as %q, want the operator's npub %q", npub, j.npub)
	}
	lowerContent := strings.ToLower(j.request.Event.Content)
	for _, forbidden := range []string{"npub1", "nsec1", "note1"} {
		if strings.Contains(lowerContent, forbidden) {
			t.Fatalf("the request content carries the bech32 reference %q, which the relay blocks: %s", forbidden, j.request.Event.Content)
		}
	}
	if j.request.RosterPubkey != j.joiner {
		t.Fatalf("the request must carry the joiner's roster pubkey: got %q want %q", j.request.RosterPubkey, j.joiner)
	}
	if j.request.ID != j.request.Event.ID || !lowerHex(j.request.ID, 64) {
		t.Fatalf("the request id must be the event id: %q / %q", j.request.ID, j.request.Event.ID)
	}

	// The request's content is EXACTLY the four declared fields. A field added
	// later (a share, a package, a secret) is not "extra data" here: it is
	// unauthenticated payload on a public relay.
	var fields map[string]any
	if err := json.Unmarshal([]byte(j.request.Event.Content), &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"at", "fips_pubkey", "roster_pubkey", "schema"}
	got := make([]string, 0, len(fields))
	for k := range fields {
		got = append(got, k)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("request content fields = %v, want %v", got, want)
	}

	// Neither event carries key material, in any casing.
	for _, ev := range []Event{j.request.Event} {
		lower := strings.ToLower(ev.Content)
		for _, forbidden := range []string{"signing_share", "key_package", "secret", "nsec", "private"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("the join request carries %q: %s", forbidden, ev.Content)
			}
		}
	}
	_, approvalEvent := j.approval(t, j.roster[0].Pubkey, tNow+1)
	if len(approvalEvent.Tags) != 0 {
		t.Fatalf("the approval must not carry tags beyond its content: %v", approvalEvent.Tags)
	}
	lower := strings.ToLower(approvalEvent.Content)
	for _, forbidden := range []string{"signing_share", "key_package", "secret", "nsec", "private"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("the approval carries %q: %s", forbidden, approvalEvent.Content)
		}
	}
}

// TestItem5ObserverSeesTheRequestAndNeverSubmitsIt is the precision the
// handover names as the one that matters most: 1455/1456 are SUBSCRIBED and
// RETAINED, and no code path reaches the submitter with them.
func TestItem5ObserverSeesTheRequestAndNeverSubmitsIt(t *testing.T) {
	j := newJoinFixture(t)
	submitter := NewMemorySubmitter()
	cursor := newFakeCursor()
	observer, err := NewObserver(ObserverConfig{
		URL: "ws://joins.example", Submitter: submitter, Cursor: cursor,
		Logger: quietLogger(), IdleTimeout: -1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// The default must be the join kinds: the production observer is built with
	// URL/Submitter/Cursor/Logger only (relayingest.go), so a default is the
	// only thing that can subscribe them.
	if !containsKind(observer.config.StoreKinds, KindJoinRequest) || !containsKind(observer.config.StoreKinds, KindJoinApprove) {
		t.Fatalf("default StoreKinds = %v, want it to name the join kinds", observer.config.StoreKinds)
	}
	// And they must NEVER be relay (submit) kinds: that would make the observer
	// submit a join request as a chain transaction.
	if IsRelayKind(KindJoinRequest) || IsRelayKind(KindJoinApprove) {
		t.Fatal("the join kinds must not be RelayKinds: the observer would submit them as chain txs")
	}

	_, approvalEvent := j.approval(t, j.roster[0].Pubkey, tNow+1)
	observer.HandleForTest(context.Background(), nostrEvent(t, &j.request.Event))
	observer.HandleForTest(context.Background(), nostrEvent(t, &approvalEvent))

	if n := len(submitter.Submissions()); n != 0 {
		t.Fatalf("the observer submitted %d join events, want 0", n)
	}
	if attempts := submitter.Attempts(j.request.ID); attempts != 0 {
		t.Fatalf("the join request reached the submitter %d times, want 0", attempts)
	}
	if attempts := submitter.Attempts(approvalEvent.ID); attempts != 0 {
		t.Fatalf("the approval reached the submitter %d times, want 0", attempts)
	}
	observer.mu.Lock()
	_, requestSeen := observer.seenIDs[j.request.ID]
	_, approvalSeen := observer.seenIDs[approvalEvent.ID]
	observer.mu.Unlock()
	if requestSeen || approvalSeen {
		t.Fatal("a store kind entered the id de-dupe set, which is the submit path's")
	}
	if advanced := cursor.advanced(); len(advanced) != 0 {
		t.Fatalf("a store kind advanced the durable cursor: %v", advanced)
	}
	if _, _, lastFrame, _ := observer.Stats(); lastFrame.IsZero() {
		t.Fatal("a store kind did not update the last-frame time, so it cannot prove liveness")
	}

	stored := observer.StoredEvents()
	if len(stored) != 2 {
		t.Fatalf("the observer retained %d events, want 2", len(stored))
	}
	ids := []string{stored[0].ID, stored[1].ID}
	sort.Strings(ids)
	want := []string{j.request.ID, approvalEvent.ID}
	sort.Strings(want)
	if strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Fatalf("retained ids = %v, want %v", ids, want)
	}
	// A tampered store event is dropped rather than retained. Swap the hex key for
	// a DIFFERENT valid key: the content was signed, so any change breaks the
	// event id/signature check.
	tampered := j.request.Event
	otherHex, err := fipsKeyHexFromNpub(testNpub(t))
	if err != nil {
		t.Fatal(err)
	}
	tampered.Content = strings.Replace(tampered.Content, j.request.FIPSPubkey, otherHex, 1)
	observer.HandleForTest(context.Background(), nostrEvent(t, &tampered))
	if n := len(observer.StoredEvents()); n != 2 {
		t.Fatalf("an unverifiable store event was retained (%d stanzas)", n)
	}
}

// TestItem5JoinKindsAreRelayOnly locks the spec's §3.5 rule. The join kinds are
// relay events under the off-chain model, so they are absent from the chain's
// published kind map AND from the kinds the observer submits. Adding either
// would put a relay-only subject in the chain's own map (which the app's
// kind-map guard asserts exactly), and adding them to RelayKinds would make the
// observer submit a join request as a chain transaction.
func TestItem5JoinKindsAreRelayOnly(t *testing.T) {
	if JoinRequestSchema != "arena.join.request.v1" || JoinApproveSchema != "arena.join.approve.v1" {
		t.Fatalf("schemas = %q / %q, want arena.join.request.v1 / arena.join.approve.v1", JoinRequestSchema, JoinApproveSchema)
	}
	for _, kind := range JoinKinds {
		for role, k := range AuctionKinds {
			if k == kind {
				t.Fatalf("AuctionKinds[%q] = %d: the join kinds are relay-only and must not be in the chain's map", role, kind)
			}
		}
		if IsRelayKind(kind) {
			t.Fatalf("kind %d is a relay (submitted) kind: that would submit a join event as a chain tx", kind)
		}
	}
	// The membership fact stays the only inbound chain kind, and it is still in
	// the map: this test is about the join layer, not about moving the fact.
	if AuctionKinds["membership"] != KindMembership {
		t.Fatalf("AuctionKinds[membership] = %d, want %d", AuctionKinds["membership"], KindMembership)
	}
}

// TestItem5PendingViewAggregatesEveryObserverDeterministically covers the
// node's /joins surface: it reads ONE view assembled from every relay observer,
// and the aggregation must be complete and ordered rather than "whichever
// observer finished first".  An unset view (no relay configured, so no observer
// was ever started) must answer with an empty list, not a panic.
func TestItem5PendingViewAggregatesEveryObserverDeterministically(t *testing.T) {
	j := newJoinFixture(t)
	_, one := j.approval(t, j.roster[0].Pubkey, tNow+1)
	_, two := j.approval(t, j.roster[1].Pubkey, tNow+2)

	empty := &relayObserverView{}
	if got := empty.stored(); len(got) != 0 {
		t.Fatalf("an unset view returned %d events", len(got))
	}
	if pending := PendingJoins(empty.stored(), j.state.Params); len(pending) != 0 {
		t.Fatalf("an unset view listed %d pending joins", len(pending))
	}

	// Two observers, as a node following two relays runs two of them: the
	// request on one, the approvals split across both.
	first, err := NewObserver(ObserverConfig{URL: "ws://a.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewObserver(ObserverConfig{URL: "ws://b.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	first.HandleForTest(context.Background(), nostrEvent(t, &j.request.Event))
	first.HandleForTest(context.Background(), nostrEvent(t, &two))
	second.HandleForTest(context.Background(), nostrEvent(t, &one))

	view := &relayObserverView{}
	view.set([]*Observer{first, second})
	stored := view.stored()
	if len(stored) != 3 {
		t.Fatalf("the view holds %d events, want 3", len(stored))
	}
	for i := 1; i < len(stored); i++ {
		if stored[i-1].CreatedAt > stored[i].CreatedAt {
			t.Fatalf("the view is not ordered: %d then %d", stored[i-1].CreatedAt, stored[i].CreatedAt)
		}
	}
	pending := PendingJoins(stored, j.state.Params)
	if len(pending) != 1 || !pending[0].Complete {
		t.Fatalf("the aggregated view does not show a complete round: %+v", pending)
	}
}

// TestItem5ObserverSubscribesTheStoreKinds pins the subscription: the join
// kinds ride the STORE's OWN retention window (a request retained before
// unrelated auction traffic committed must be re-read on restart), never the
// auction cursor and never the recent liveness window.
func TestItem5ObserverSubscribesTheStoreKinds(t *testing.T) {
	submitter := NewMemorySubmitter()
	const resumeAt = 1_800_000_500
	since := time.Unix(resumeAt, 0).UTC()
	observer, err := NewObserver(ObserverConfig{
		URL: "ws://joinsub.example", Submitter: submitter, Logger: quietLogger(),
		Since: &since, IdleTimeout: -1, ReconnectDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu  sync.Mutex
		got []nostr.Filter
	)
	observer.connect = func(_ context.Context, _ string, f nostr.Filters) (*relaySubscription, error) {
		mu.Lock()
		got = append(got, append([]nostr.Filter(nil), f...)...)
		mu.Unlock()
		return fakeSubscription(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = observer.Run(ctx) }()
	waitFor(t, 4*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) > 0
	}, "the session to subscribe")

	mu.Lock()
	filters := append([]nostr.Filter(nil), got...)
	mu.Unlock()
	byKind := map[int]nostr.Filter{}
	for _, f := range filters {
		byKind[f.Kinds[0]] = f
	}
	now := time.Now().Unix()
	// The store kinds must NOT be anchored to the auction cursor: it advances
	// on unrelated create/bid traffic, so a request retained before that
	// traffic committed would fall outside a restart's window and be lost.
	// They ask the STORE'S OWN retention window instead -- a function of the
	// clock and storeTTL, never of what the auction cursor has seen.
	low, high := storeWindowStart(time.Unix(now-2, 0)).Unix(), storeWindowStart(time.Unix(now+2, 0)).Unix()
	for _, kind := range JoinKinds {
		f, ok := byKind[kind]
		if !ok {
			t.Fatalf("the subscription omits store kind %d: %v", kind, byKind)
		}
		if f.Since == nil {
			t.Fatalf("store kind %d has no since window", kind)
		}
		got := int64(*f.Since)
		if got == resumeAt-1 {
			t.Fatalf("store kind %d is anchored to the shared auction cursor %d: a retained request would be lost", kind, resumeAt-1)
		}
		if got < low || got > high {
			t.Fatalf("store kind %d asked from %d, want the store window in [%d,%d]", kind, got, low, high)
		}
	}
}

// TestItem5PendingListIsTheObserversViewPlusCommittedFacts: the pending list is
// the observer's retained relay events resolved against committed Params. The
// cache is the observer's own store (an explicit request cache) -- chosen
// because a relay re-read would add a second network dependency to the admin
// path. A restart rebuilds it from the STORE'S OWN retention window, not from
// the auction cursor (which advances on unrelated create/bid traffic and would
// skip a request retained before that traffic committed).
func TestItem5PendingListIsTheObserversViewPlusCommittedFacts(t *testing.T) {
	j := newJoinFixture(t)
	seen := []Event{j.request.Event}

	// The request alone is pending, with nothing collected.
	pending := PendingJoins(seen, j.state.Params)
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(pending))
	}
	if pending[0].RequestID != j.request.ID || pending[0].FIPSNpub != j.npub {
		t.Fatalf("pending row = %+v", pending[0])
	}
	if pending[0].Complete {
		t.Fatal("a request with no approvals must not be complete")
	}
	if len(pending[0].Missing) != len(j.roster) {
		t.Fatalf("missing = %v, want all %d roster members", pending[0].Missing, len(j.roster))
	}

	// One proposal (a single approval) does not complete the round.
	_, one := j.approval(t, j.roster[0].Pubkey, tNow+1)
	pending = PendingJoins(append(seen, one), j.state.Params)
	if pending[0].Complete || len(pending[0].Approvals) != 1 {
		t.Fatalf("a single approval completed the round: %+v", pending[0])
	}
	missing := pending[0].Missing
	if len(missing) != 1 || missing[0] != j.roster[1].Pubkey {
		t.Fatalf("missing = %v, want [%s]", missing, j.roster[1].Pubkey)
	}

	// All of them complete it.
	all := append(seen, j.allApprovals(t)...)
	pending = PendingJoins(all, j.state.Params)
	if !pending[0].Complete || len(pending[0].Missing) != 0 {
		t.Fatalf("a complete round is not complete: %+v", pending[0])
	}

	// Commit the fact (Item 2's path) and the request stops being pending: the
	// committed fact set is the other half of the list.
	factEvent, _ := j.factForRequest(t, nil, nil)
	withSeam(t, j.lookup())
	if err := j.state.applyMembershipFact(factEvent, j.env()); err != nil {
		t.Fatalf("the fact for a complete round must apply: %v", err)
	}
	if left := PendingJoins(all, j.state.Params); len(left) != 0 {
		t.Fatalf("an admitted joiner is still pending: %+v", left)
	}
}

// TestItem5PendingListIsDeterministicAcrossManyCalls is the LESSONS §2 probe:
// nothing emitted may depend on map iteration order. The list and every refusal
// text it carries are pure functions of the events and the committed roster, so
// 200 calls must produce identical bytes.
func TestItem5PendingListIsDeterministicAcrossManyCalls(t *testing.T) {
	j := newJoinFixture(t)
	// Three requests and a partial approval set each, so the "missing" list has
	// more than one candidate for whichever order the maps yield.
	seen := []Event{j.request.Event}
	for i := 0; i < 3; i++ {
		sk, pub := newNostrKey(t)
		_ = sk
		ev, err := BuildJoinRequestEvent(sk, pub, testNpub(t), tNow+int64(i))
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, *ev)
	}
	_, one := j.approval(t, j.roster[0].Pubkey, tNow+9)
	seen = append(seen, one)

	first, err := json.Marshal(PendingJoins(seen, j.state.Params))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		got, err := json.Marshal(PendingJoins(seen, j.state.Params))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, got) {
			t.Fatalf("call %d differs:\n first %s\n got   %s", i, first, got)
		}
	}
	// And the missing list is sorted, not "whatever the map gave".
	for _, row := range PendingJoins(seen, j.state.Params) {
		if !sort.StringsAreSorted(row.Missing) {
			t.Fatalf("missing list is not sorted: %v", row.Missing)
		}
	}
}

// ---------------------------------------------------------------------------
// The request binding — what the approval signature covers.

// TestItem5ApprovalIsBoundToTheRequestsOwnContent is the Item 2 defect class,
// at the relay layer: a genuine approval round for one request must not
// authorise another, and no free-standing nonce may be the binding.
func TestItem5ApprovalIsBoundToTheRequestsOwnContent(t *testing.T) {
	j := newJoinFixture(t)
	approval, _ := j.approval(t, j.roster[0].Pubkey, tNow+1)

	// The genuine binding holds.
	if err := approval.Verify(j.request, j.state.Params.Roster()); err != nil {
		t.Fatalf("the genuine approval does not bind to its own request: %v", err)
	}

	// A DIFFERENT request (another joiner, another npub, a different id): the
	// same approval must be refused by name.
	otherSk, otherPub := newNostrKey(t)
	otherEv, err := BuildJoinRequestEvent(otherSk, otherPub, testNpub(t), tNow+7)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ParseJoinRequest(otherEv)
	if err != nil {
		t.Fatal(err)
	}
	if err := approval.Verify(other, j.state.Params.Roster()); !errors.Is(err, ErrJoinApprovalRequestMismatch) {
		t.Fatalf("an approval for one request accepted another: err = %v, want %v", err, ErrJoinApprovalRequestMismatch)
	}

	// The request id alone is not the binding: hold the id and swap the content
	// the approval actually covered (the LESSONS §1 "caller-chosen value" probe).
	forged := *other
	forged.ID = j.request.ID
	if err := approval.Verify(&forged, j.state.Params.Roster()); !errors.Is(err, ErrJoinApprovalRequestMismatch) {
		t.Fatalf("swapping the request content under a fixed id was accepted: err = %v, want %v", err, ErrJoinApprovalRequestMismatch)
	}

	// The approval names the request id and the hash of the request's OWN
	// content, and both must agree.
	if approval.RequestID != j.request.ID {
		t.Fatalf("approval.request_id = %q, want the request id %q", approval.RequestID, j.request.ID)
	}
	if approval.RequestHash != j.request.RequestHash() || !lowerHex(approval.RequestHash, 64) {
		t.Fatalf("approval.request_hash = %q, want %q", approval.RequestHash, j.request.RequestHash())
	}
	// The hash is over the content, so a payload swap changes it.
	swapped := *j.request
	swapped.FIPSPubkey = testNpub(t)
	if swapped.RequestHash() == j.request.RequestHash() {
		t.Fatal("the request hash does not cover the request's own content")
	}
	// And it never equals the id, so an id alone is never mistaken for content.
	if j.request.RequestHash() == j.request.ID {
		t.Fatal("the request hash must not be the request id")
	}

	// An approval signed by a key outside the pre-change roster is refused,
	// even though it binds to the right request.
	strangerSk, _ := newNostrKey(t)
	strangerEv, err := BuildJoinApprovalEvent(strangerSk, j.request, tNow+2)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := ParseJoinApproval(strangerEv)
	if err != nil {
		t.Fatal(err)
	}
	if err := stranger.Verify(j.request, j.state.Params.Roster()); !errors.Is(err, ErrJoinNotRoster) {
		t.Fatalf("an approval from outside the roster was accepted: err = %v, want %v", err, ErrJoinNotRoster)
	}
}

// TestItem5MalformedRequestsAndApprovalsAreRefusedByName pins the parsers'
// refusals, each with its own name.
func TestItem5MalformedRequestsAndApprovalsAreRefusedByName(t *testing.T) {
	j := newJoinFixture(t)

	cases := []struct {
		name   string
		build  func(t *testing.T) *Event
		parse  func(*Event) error
		want   error
		detail string
	}{
		{
			name: "request with no schema",
			build: func(t *testing.T) *Event {
				ev, err := SignEvent(j.joinerSk, KindJoinRequest, `{"roster_pubkey":"`+j.joiner+`","fips_pubkey":"`+j.npub+`","at":1}`, nil, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return ev
			},
			parse: func(ev *Event) error { _, err := ParseJoinRequest(ev); return err },
			want:  ErrJoinBadSchema,
		},
		{
			name: "request whose roster pubkey is not 64 lowercase hex",
			build: func(t *testing.T) *Event {
				return signedJoinRequest(t, j.joinerSk, "NOT-A-PUBKEY", j.npub, tNow)
			},
			parse: func(ev *Event) error { _, err := ParseJoinRequest(ev); return err },
			want:  ErrJoinBadRequestKey,
		},
		{
			name: "request whose fips pubkey is not the wire's 64-hex key",
			build: func(t *testing.T) *Event {
				return signedJoinRequest(t, j.joinerSk, j.joiner, "fd85:4474:5d85::1", tNow)
			},
			parse: func(ev *Event) error { _, err := ParseJoinRequest(ev); return err },
			want:  ErrJoinBadFIPSPubkey,
		},
		{
			name: "request that still carries the old bech32 form",
			build: func(t *testing.T) *Event {
				last := j.npub[len(j.npub)-1]
				replacement := byte('x')
				if last == 'x' {
					replacement = 'q'
				}
				bad := j.npub[:len(j.npub)-1] + string(replacement)
				if bad == j.npub {
					t.Fatal("fixture did not tamper the npub")
				}
				return signedJoinRequest(t, j.joinerSk, j.joiner, bad, tNow)
			},
			parse: func(ev *Event) error { _, err := ParseJoinRequest(ev); return err },
			want:  ErrJoinBadFIPSPubkey,
		},
		{
			name: "request that names no time",
			build: func(t *testing.T) *Event {
				return signedJoinRequest(t, j.joinerSk, j.joiner, j.npub, 0)
			},
			parse: func(ev *Event) error { _, err := ParseJoinRequest(ev); return err },
			want:  ErrJoinBadSchema,
		},
		{
			name: "approval with no schema",
			build: func(t *testing.T) *Event {
				ev, err := SignEvent(j.keys[j.roster[0].Pubkey], KindJoinApprove,
					`{"request_id":"`+j.request.ID+`","request_hash":"`+j.request.RequestHash()+`","approver":"`+j.roster[0].Pubkey+`","at":1}`, nil, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return ev
			},
			parse: func(ev *Event) error { _, err := ParseJoinApproval(ev); return err },
			want:  ErrJoinBadSchema,
		},
		{
			name: "approval whose approver field is not its signer",
			build: func(t *testing.T) *Event {
				ev, err := SignEvent(j.keys[j.roster[0].Pubkey], KindJoinApprove,
					`{"schema":"`+JoinApproveSchema+`","request_id":"`+j.request.ID+`","request_hash":"`+j.request.RequestHash()+`","approver":"`+j.roster[1].Pubkey+`","at":1}`, nil, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return ev
			},
			parse: func(ev *Event) error { _, err := ParseJoinApproval(ev); return err },
			want:  ErrJoinBadSchema,
		},
		{
			name: "approval with a non-hex request hash",
			build: func(t *testing.T) *Event {
				ev, err := BuildJoinApprovalEvent(j.keys[j.roster[0].Pubkey], j.request, tNow)
				if err != nil {
					t.Fatal(err)
				}
				ev.Content = strings.Replace(ev.Content, j.request.RequestHash(), "zz", 1)
				ev, err = SignEvent(j.keys[j.roster[0].Pubkey], KindJoinApprove, ev.Content, nil, tNow)
				if err != nil {
					t.Fatal(err)
				}
				return ev
			},
			parse: func(ev *Event) error { _, err := ParseJoinApproval(ev); return err },
			want:  ErrJoinBadSchema,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.parse(tc.build(t))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v (%s)", err, tc.want, tc.detail)
			}
		})
	}

	// A request signed by somebody else's key (the event signature is the
	// authority, never the content's claim) is refused.
	ev, err := BuildJoinRequestEvent(j.joinerSk, j.joiner, j.npub, tNow)
	if err != nil {
		t.Fatal(err)
	}
	ev.Content = strings.Replace(ev.Content, j.joiner, j.roster[0].Pubkey, 1)
	if _, err := ParseJoinRequest(ev); err == nil {
		t.Fatal("a request whose content was edited after signing must be refused")
	}

	// The roster check belongs to the approval, not the request: a stranger
	// asking IS the point.
	cp := j.request.Event
	if _, err := ParseJoinRequest(&cp); err != nil {
		t.Fatalf("a request from a key outside the roster must still parse: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 2 — a proposal does not admit, and a joiner cannot self-admit.

// TestItem5ProposalDoesNotAdmit: neither the request nor any approval is a
// transaction, and neither moves committed state.
func TestItem5ProposalDoesNotAdmit(t *testing.T) {
	j := newJoinFixture(t)
	app := NewApp()
	app.st = j.state

	before := j.state.canonical()
	beforeParams, err := json.Marshal(j.state.Params)
	if err != nil {
		t.Fatal(err)
	}

	_, one := j.approval(t, j.roster[0].Pubkey, tNow+1)
	for _, ev := range []Event{j.request.Event, one} {
		if _, txErr := EventTransaction(ev); txErr == nil {
			t.Fatalf("a join-layer event must not be a chain transaction: %s", ev.Content)
		}
		res, err := app.CheckTx(context.Background(), &abci.CheckTxRequest{Tx: jsonBytes(t, ev)})
		if err != nil {
			t.Fatal(err)
		}
		if res.Code == 0 {
			t.Fatalf("CheckTx admitted kind %d: %s", ev.Kind, res.Log)
		}
	}

	after := j.state.canonical()
	if !bytes.Equal(before, after) {
		t.Fatalf("a proposal changed committed state:\n before %s\n after  %s", before, after)
	}
	afterParams, err := json.Marshal(j.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeParams, afterParams) {
		t.Fatalf("a proposal changed Params:\n before %s\n after  %s", beforeParams, afterParams)
	}
	// And the committed validator set is untouched.
	if len(j.state.Params.Validators) != 2 {
		t.Fatalf("the roster moved: %v", j.state.Params.Validators)
	}
}

// TestItem5JoinerCannotSelfAdmit: only a COMPLETE approval set carried in the
// 1453 fact admits anyone. A request, and the joiner's own approval, do not.
func TestItem5JoinerCannotSelfAdmit(t *testing.T) {
	j := newJoinFixture(t)
	oldKey := j.state.Params.GroupKey

	// The joiner approves its own request: it is outside the pre-change roster,
	// so the round can never complete and the fact is refused by name.
	joinerEv, err := BuildJoinApprovalEvent(j.joinerSk, j.request, tNow+1)
	if err != nil {
		t.Fatal(err)
	}
	joinerApproval, err := ParseJoinApproval(joinerEv)
	if err != nil {
		t.Fatal(err)
	}
	if err := joinerApproval.Verify(j.request, j.state.Params.Roster()); !errors.Is(err, ErrJoinNotRoster) {
		t.Fatalf("the joiner's own approval was accepted: err = %v, want %v", err, ErrJoinNotRoster)
	}
	round := PendingJoins([]Event{j.request.Event, *joinerEv}, j.state.Params)
	if len(round) != 1 || round[0].Complete {
		t.Fatalf("a self-approval completed the round: %+v", round)
	}

	// A fact signed by the JOINER is refused by Item 2's rule, and the chain's
	// key does not move.
	factEvent, _ := j.factWith(t, j.joinerSk, nil)
	withSeam(t, j.lookup())
	if err := j.state.applyMembershipFact(factEvent, j.env()); !errors.Is(err, ErrMembershipNotRoster) {
		t.Fatalf("a fact signed by the joiner was accepted: err = %v, want %v", err, ErrMembershipNotRoster)
	}
	if groupKeyX(j.state.Params.GroupKey) != groupKeyX(oldKey) {
		t.Fatal("the chain's group key moved on a self-admission attempt")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 3 & 4 — the fact's validation decides, not the relay.

// TestItem5PartialApprovalSetRefusedByTheFactValidation: the relay round and
// the fact agree. A partial set is refused by Item 2's rule, by name, leaving
// Params and canonical() byte-identical.
func TestItem5PartialApprovalSetRefusedByTheFactValidation(t *testing.T) {
	j := newJoinFixture(t)
	// The relay-side view: one approval, not complete.
	_, one := j.approval(t, j.roster[0].Pubkey, tNow+1)
	if round := PendingJoins([]Event{j.request.Event, one}, j.state.Params); round[0].Complete {
		t.Fatal("a partial relay round is complete")
	}

	// The fact carrying that partial set. It is built by hand rather than
	// through factForRequest, because the partial set has to survive the
	// approval re-signing that setting the request id forces.
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	c.Approvals = j.approvalsFor(t, &c, j.roster...)[:1]
	ev, err := BuildMembershipFactEvent(j.keys[j.roster[0].Pubkey], c, tNow)
	if err != nil {
		t.Fatal(err)
	}
	withSeam(t, j.lookup())
	before := j.state.canonical()
	beforeParams, err := json.Marshal(j.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	got := j.state.applyMembershipFact(ev, j.env())
	if !errors.Is(got, ErrMembershipApprovalIncomplete) {
		t.Fatalf("a partial approval set was not refused by the fact's validation: err = %v, want %v", got, ErrMembershipApprovalIncomplete)
	}
	if after := j.state.canonical(); !bytes.Equal(before, after) {
		t.Fatalf("a refused fact mutated state:\n before %s\n after  %s", before, after)
	}
	afterParams, err := json.Marshal(j.state.Params)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeParams, afterParams) {
		t.Fatalf("a refused fact mutated Params:\n before %s\n after  %s", beforeParams, afterParams)
	}
	if len(j.state.Params.Cohorts) != 0 {
		t.Fatalf("a refused fact left a materialised cohort behind: %+v", j.state.Params.Cohorts)
	}
}

// TestItem5CompleteApprovalSetAppliesTheFact: a complete round is accepted and
// the joiner joins the committed roster.
func TestItem5CompleteApprovalSetAppliesTheFact(t *testing.T) {
	j := newJoinFixture(t)
	seen := append([]Event{j.request.Event}, j.allApprovals(t)...)
	round := PendingJoins(seen, j.state.Params)
	if len(round) != 1 || !round[0].Complete {
		t.Fatalf("the complete relay round is not complete: %+v", round)
	}

	factEvent, content := j.factForRequest(t, nil, nil)
	// The fact names this request and admits its joiner: the submit-time
	// binding (node-local, never inside the transition).
	if err := round[0].BindsFact(&content); err != nil {
		t.Fatalf("the fact does not bind to the request it was collected for: %v", err)
	}
	withSeam(t, j.lookup())
	if err := j.state.applyMembershipFact(factEvent, j.env()); err != nil {
		t.Fatalf("a complete approval set must be accepted: %v", err)
	}
	if !j.state.Params.IsValidator(j.joiner) {
		t.Fatalf("the joiner is not in the committed roster: %v", j.state.Params.Validators)
	}
	if len(j.state.Params.Cohorts) != 2 {
		t.Fatalf("cohorts = %d, want the materialised legacy entry plus the new one", len(j.state.Params.Cohorts))
	}
	if j.state.Params.Cohorts[1].ID != "cohort-2" || j.state.Params.Cohorts[1].GroupKey != j.nextKey {
		t.Fatalf("the new cohort is wrong: %+v", j.state.Params.Cohorts[1])
	}

	// A fact naming a DIFFERENT request is refused at submit time, before it is
	// ever signed: this is the binding the handover asks to be stated.
	other := round[0]
	other.RequestID = strings.Repeat("11", 32)
	if err := other.BindsFact(&content); !errors.Is(err, ErrJoinFactRequestMismatch) {
		t.Fatalf("a fact naming another request bound anyway: err = %v, want %v", err, ErrJoinFactRequestMismatch)
	}

	// And a fact that does not admit the request's joiner is refused too.
	noJoiner := content
	noJoiner.Members = []ValidatorKey{{Pubkey: j.roster[0].Pubkey, Name: "v1", Index: 1}, {Pubkey: j.roster[1].Pubkey, Name: "v2", Index: 2}}
	if err := round[0].BindsFact(&noJoiner); !errors.Is(err, ErrJoinFactRequestMismatch) {
		t.Fatalf("a fact that omits the joiner bound anyway: err = %v, want %v", err, ErrJoinFactRequestMismatch)
	}
}

// ---------------------------------------------------------------------------
// FIPS pubkey encoding — the npub the ACL step consumes.

func TestItem5FIPSPubkeyRoundTripsAndIsChecked(t *testing.T) {
	sk, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := sk.PubKey().SerializeCompressed()[1:]
	npub, err := EncodeFIPSPubkey(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeFIPSPubkey(npub)
	if err != nil {
		t.Fatalf("a valid npub was refused: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("round trip = %x, want %x", got, raw)
	}
	// The real keys on this host are well-formed.
	for _, real := range []string{
		"npub1xhu96xyr4s2v4pkt6gggf060wqk6m279p9vu0uvvnnd3kv83p4ysqcsd6l",
		"npub1tf9sl58f96pdsl3hvms93e8l4rzzh0q0m02xqg89x0s6nmgtza7q4n8r0w",
		"npub1whqcnl3mr6mjjlazr6lgk5cajvrup5tlnuld2qwl7swps7hu5fcqh7kyy2",
	} {
		if _, err := decodeFIPSPubkey(real); err != nil {
			t.Fatalf("a real FIPS npub was refused: %s: %v", real, err)
		}
	}
	for _, bad := range []string{
		"", "npub1", "NPUB1XHU96XYR4S2V4PKT6GGGF060WQK6M279P9VU0UVVNND3KV83P4YSQCSD6L",
		"nsec1xhu96xyr4s2v4pkt6gggf060wqk6m279p9vu0uvvnnd3kv83p4ysqcsd6l",
		"npub1xhu96xyr4s2v4pkt6gggf060wqk6m279p9vu0uvvnnd3kv83p4ysqcsd6x",
		"fd85:4474:5d85:e1f1:5e9f:9ab4:58e7:94fb",
	} {
		if _, err := decodeFIPSPubkey(bad); err == nil {
			t.Fatalf("a malformed npub was accepted: %q", bad)
		}
	}
}

// ---------------------------------------------------------------------------
// Acceptance 5 — the FIPS ACL step is documented. Superseded in FORM by
// RULING-2026-12-06: the ACL is no longer an operator LOOP before the
// ceremony; the VALIDATOR admits the COMMITTED npub after the fact and the
// join is confirmed by a probe. The properties this test keeps are the ones
// that still bind: the file is named, the derived drop-in is named, and the
// daemon is never restarted to force a reload.

func TestItem5RunbookDocumentsTheACLLoop(t *testing.T) {
	const rel = "../docs/RUNBOOK-join-admission.md"
	path := filepath.Join(".", rel)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the join-admission runbook is missing (%s): %v", rel, err)
	}
	doc := strings.ToLower(string(raw))
	for _, want := range []struct{ needle, why string }{
		{"peers.allow", "the runbook must name the ACL file the validator writes"},
		{"fips.d/peer-", "the runbook must name the firewall drop-in that is derived from it"},
		{"every validator", "admission is per validator host, not a central step"},
		{"fipsctl acl show", "the runbook must name the mode/entry verification"},
		{"probe", "the runbook must require the handshake/probe confirmation"},
		{"do not restart", "the runbook must warn against restarting the FIPS daemon"},
		{"do not pre-open", "the runbook must forbid pre-opening the ACL"},
	} {
		if !strings.Contains(doc, want.needle) {
			t.Fatalf("the runbook does not contain %q (%s)", want.needle, want.why)
		}
	}
	// The old pre-open helper must not be a live instruction.
	if strings.Contains(doc, "sudo -n /usr/local/sbin/fips-allow-peer") {
		t.Fatalf("the runbook still tells the operator to pre-open the ACL with fips-allow-peer")
	}
}

// ---------------------------------------------------------------------------
// small helpers

func containsKind(kinds []int, kind int) bool {
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func jsonBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
