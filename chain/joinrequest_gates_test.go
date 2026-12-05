package main

// The audit follow-ups whose assertions depend on identifiers added WITH the
// fix (the /joins gate, the observer-kind overlap refusal, the approval
// builder's guard). Each was also mutation-probed after implementation: the
// guard was removed and the test was seen to fail, so none of them is a test
// that cannot fail.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// FIX 5 -- the /joins surface is gated.

// The mesh listener carries /joins with no authorisation, and the runbook
// opens the FIPS ACL to the joiner BEFORE the ceremony. So a not-yet-admitted
// stranger can reach the port and, unguarded, enumerate every other pending
// request and every validator's votes. The gate is the mesh peer list.
func TestItem5JoinsSurfaceIsGatedToMeshPeers(t *testing.T) {
	j := newJoinFixture(t)
	observer, err := NewObserver(ObserverConfig{URL: "ws://gate.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	observer.HandleForTest(context.Background(), nostrEvent(t, &j.request.Event))
	view := &relayObserverView{}
	view.set([]*Observer{observer})

	peers := []string{"10.0.0.1:7101", "10.0.0.2:7102"}
	handler := joinsHandler(view, func() Params { return j.state.Params }, peers)

	cases := []struct {
		name   string
		remote string
		want   int
	}{
		{"a configured mesh peer", "10.0.0.2:55555", http.StatusOK},
		{"the node itself on loopback", "127.0.0.1:55555", http.StatusOK},
		{"loopback, IPv6 spelling", "[::1]:55555", http.StatusOK},
		{"a joiner admitted to the FIPS ACL but not the peer list", "10.9.9.9:55555", http.StatusForbidden},
		{"a stranger", "203.0.113.7:55555", http.StatusForbidden},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/joins", nil)
		req.RemoteAddr = tc.remote
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s (%s): status = %d, want %d; body %s", tc.name, tc.remote, rec.Code, tc.want, rec.Body.String())
		}
		if tc.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "joins_not_a_peer") {
			t.Fatalf("%s: refused, but not by the named error: %s", tc.name, rec.Body.String())
		}
	}

	// The permitted response is the pending list, and it names the signer.
	req := httptest.NewRequest(http.MethodGet, "/joins", nil)
	req.RemoteAddr = "10.0.0.2:55555"
	rec := httptest.NewRecorder()
	handler(rec, req)
	var rows []PendingJoin
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("the gated response is not the pending list: %v (%s)", err, rec.Body.String())
	}
	if len(rows) != 1 || rows[0].RequestID != j.request.ID || rows[0].Signer != j.joiner {
		t.Fatalf("the gated response does not carry the pending row and its signer: %s", rec.Body.String())
	}

	// It is a read-only surface.
	post := httptest.NewRequest(http.MethodPost, "/joins", nil)
	post.RemoteAddr = "10.0.0.2:55555"
	rec = httptest.NewRecorder()
	handler(rec, post)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /joins = %d, want 405", rec.Code)
	}
}

// FIX 6 -- the runbook must describe round 2, or an operator follows it into a
// refusal. The fact's approvals are fresh signatures over the admission digest
// (group key, PKP, members), which do not exist until the ceremony; the relay
// approvals are over the request and cannot be reused.
func TestItem5RunbookDocumentsTheSecondSigningRound(t *testing.T) {
	raw, err := os.ReadFile("../docs/RUNBOOK-join-admission.md")
	if err != nil {
		t.Fatalf("the join-admission runbook is missing: %v", err)
	}
	doc := strings.ToLower(string(raw))
	for _, want := range []string{
		"round 2",
		"two signing rounds",
		"signature domain",
		"not enforced by the chain",
		"admission digest",
		"joins_not_a_peer",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("the runbook does not contain %q; an operator would follow §5 into membership_approval_incomplete", want)
		}
	}
}

// ---------------------------------------------------------------------------
// NITs.

// A kind in both ProbeKinds and StoreKinds is silently never retained, because
// handle() asks probeKind first. That is a configuration hole with no visible
// symptom, so NewObserver refuses it by name.
func TestItem5StoreAndProbeKindsMayNotOverlap(t *testing.T) {
	_, err := NewObserver(ObserverConfig{
		URL: "ws://overlap.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(),
		ProbeKinds: []int{KindJoinRequest}, StoreKinds: []int{KindJoinRequest},
	})
	if !errors.Is(err, ErrObserverKindOverlap) {
		t.Fatalf("NewObserver with a kind in both ProbeKinds and StoreKinds: err = %v, want %v", err, ErrObserverKindOverlap)
	}
	// The defaults do not overlap, and a distinct store kind is still accepted.
	if _, err := NewObserver(ObserverConfig{URL: "ws://distinct.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), ProbeKinds: []int{KindStateCommit}, StoreKinds: []int{KindJoinApprove}}); err != nil {
		t.Fatalf("a valid probe/store split was refused: %v", err)
	}
}

// The approval builder writes a request hash; it must not write one it has not
// validated, and it must not produce the unbound request shape either.
func TestItem5BuildersRefuseUnboundShapes(t *testing.T) {
	sk, _ := newNostrKey(t)
	if _, err := BuildJoinApprovalEvent(sk, &JoinRequest{ID: strings.Repeat("a", 64)}, tNow); !errors.Is(err, ErrJoinBadRequestKey) {
		t.Fatalf("BuildJoinApprovalEvent accepted a request with no fields: err = %v, want %v", err, ErrJoinBadRequestKey)
	}

	otherSk, otherPub := newNostrKey(t)
	_, rosterPub := newNostrKey(t)
	if _, err := BuildJoinRequestEvent(otherSk, rosterPub, testNpub(t), tNow); !errors.Is(err, ErrJoinRequestKeyMismatch) {
		t.Fatalf("BuildJoinRequestEvent built a request naming %s under %s: err = %v, want %v", rosterPub, otherPub, err, ErrJoinRequestKeyMismatch)
	}
}

// ---------------------------------------------------------------------------
// FIX 3 -- the served view must be built from the verified records, and the
// cached path must agree with the raw path byte for byte.

func TestItem5StoredViewIsTheVerifiedView(t *testing.T) {
	j := newJoinFixture(t)
	observer, err := NewObserver(ObserverConfig{URL: "ws://cached.example", Submitter: NewMemorySubmitter(), Logger: quietLogger(), IdleTimeout: -1})
	if err != nil {
		t.Fatal(err)
	}
	typo := typoApproval(t, j.keys[j.roster[0].Pubkey], j.request, j.roster[0].Pubkey, tNow+1)
	_, corrected := j.approval(t, j.roster[1].Pubkey, tNow+2)
	observer.HandleForTest(context.Background(), nostrEvent(t, &j.request.Event))
	observer.HandleForTest(context.Background(), nostrEvent(t, &typo))
	observer.HandleForTest(context.Background(), nostrEvent(t, &corrected))

	stored := observer.StoredJoins()
	if len(stored) != 3 {
		t.Fatalf("stored records = %d, want 3", len(stored))
	}
	for _, item := range stored {
		// The record carries its parsed form: the parse (and verification)
		// happened in retain, not per GET.
		if item.Event.Kind == KindJoinRequest && item.Request == nil {
			t.Fatalf("a stored request carries no parsed record: %+v", item.Event)
		}
		if item.Event.Kind == KindJoinApprove && item.Approval == nil {
			t.Fatalf("a stored approval carries no parsed record: %+v", item.Event)
		}
	}

	raw, err := json.Marshal(PendingJoins(observer.StoredEvents(), j.state.Params))
	if err != nil {
		t.Fatal(err)
	}
	cached, err := json.Marshal(PendingJoinsStored(stored, j.state.Params))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, cached) {
		t.Fatalf("the cached view and the raw view disagree:\n raw    %s\n cached %s", raw, cached)
	}
	// The typo'd approval is refused, and the row still counts the valid one.
	var rows []PendingJoin
	if err := json.Unmarshal(cached, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || len(rows[0].Rejected) != 1 || len(rows[0].Approvals) != 1 {
		t.Fatalf("the stored view does not show the typo refusal: %s", cached)
	}
}
