package main

// Item 6, half A: the operator CLI for the join flow, including the SECOND
// signing round (the admission digest) that the runbook did not describe.
//
// These tests reference functions, option types and error names that do not
// exist until the item lands, so the file does not COMPILE at base. That is
// the honest "fails first" statement for this half -- it is not behavioural
// evidence. The behavioural evidence is the mutation probes recorded in the
// report (the round-2 refusal was removed and this suite was seen to fail; the
// anchor override was removed and the anchor test was seen to fail).
//
// What is proven here, against the handover's acceptance 4:
//
//	request -> approve -> round-2 sign -> fact-submit, end to end through the
//	CLI's own entry points, ending in a real chain-side Parse/apply.
//
// Plus the trap the runbook omitted: the two rounds are over DIFFERENT
// signature domains and one cannot be pasted into the other.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// ---------------------------------------------------------------------------
// Fixtures.

// writeVerdictKeyFile writes a validator's verdict key in the shape
// `arena keygen` writes and `loadVerdictKey` reads.
func writeVerdictKeyFile(t *testing.T, path string, sk *btcec.PrivateKey) {
	t.Helper()
	raw, err := json.Marshal(verdictKeyFile{Pubkey: NostrPubkeyHex(sk), Secret: hex.EncodeToString(sk.Serialize())})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// admissionPayloadFile writes the PAYLOAD of a fact -- no approvals, no anchor,
// because both are chosen at submission time and the digest covers neither.
func admissionPayloadFile(t *testing.T, dir, name string, c MembershipFactContent) string {
	t.Helper()
	c.Approvals = nil
	c.Height = 0
	c.BlockHash = ""
	raw, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// pendingRowFor builds the operator's row for the fixture's request, with the
// approvals the given key holders have published.
func pendingRowFor(t *testing.T, j *joinFixture) PendingJoin {
	t.Helper()
	rows := PendingJoins([]Event{j.request.Event}, j.state.Params)
	if len(rows) != 1 {
		t.Fatalf("fixture produced %d pending rows, want 1", len(rows))
	}
	return rows[0]
}

// recordingPublisher captures the events a CLI command publishes.
type recordingPublisher struct {
	events []Event
	err    error
}

func (p *recordingPublisher) publish(_ context.Context, _ string, ev *Event) error {
	if p.err != nil {
		return p.err
	}
	p.events = append(p.events, *ev)
	return nil
}

// ---------------------------------------------------------------------------
// Acceptance 4, step 1 -- publish the request, print the event id and the npub.

func TestItem6JoinRequestPrintsTheEventIDAndTheFIPSNpub(t *testing.T) {
	j := newJoinFixture(t)
	keyPath := filepath.Join(t.TempDir(), "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, j.joinerSk)

	var out bytes.Buffer
	pub := &recordingPublisher{}
	err := runJoinRequest(joinRequestOpts{
		KeyPath: keyPath, FIPSNpub: j.npub, Relay: defaultJoinRelay, At: tNow,
	}, &out, pub.publish)
	if err != nil {
		t.Fatalf("runJoinRequest: %v", err)
	}
	if len(pub.events) != 1 {
		t.Fatalf("published %d events, want 1", len(pub.events))
	}
	published, err := ParseJoinRequest(&pub.events[0])
	if err != nil {
		t.Fatalf("the published event is not a valid join request: %v", err)
	}
	if published.ID == "" || published.ID != pub.events[0].ID {
		t.Fatalf("the request id is not the event id: %q / %q", published.ID, pub.events[0].ID)
	}
	// The task's two mandatory outputs: the event id and the FIPS npub.
	for _, want := range []string{published.ID, j.npub, j.joiner, defaultJoinRelay, "request hash"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the request output does not carry %q:\n%s", want, out.String())
		}
	}
	// The roster key the request names IS the key that signed it; there is no
	// CLI path around ErrJoinRequestKeyMismatch, and the CLI never takes a
	// second, caller-chosen roster key.
	if published.RosterPubkey != NostrPubkeyHex(j.joinerSk) {
		t.Fatalf("the request names %s but was signed by %s", published.RosterPubkey, NostrPubkeyHex(j.joinerSk))
	}
}

func TestItem6JoinRequestRefusesAnUnreadableKey(t *testing.T) {
	j := newJoinFixture(t)
	var out bytes.Buffer
	pub := &recordingPublisher{}
	err := runJoinRequest(joinRequestOpts{
		KeyPath: filepath.Join(t.TempDir(), "missing.json"), FIPSNpub: j.npub, Relay: defaultJoinRelay, At: tNow,
	}, &out, pub.publish)
	if !errors.Is(err, ErrJoinKeyUnreadable) {
		t.Fatalf("runJoinRequest with no key: err = %v, want %v", err, ErrJoinKeyUnreadable)
	}
	if len(pub.events) != 0 {
		t.Fatalf("a refused request published %d events", len(pub.events))
	}
}

// ---------------------------------------------------------------------------
// Acceptance 4, step 2 -- the operator's pending view.

func TestItem6JoinListRendersEveryFieldTheOperatorNeeds(t *testing.T) {
	j := newJoinFixture(t)
	// One valid approval and one mistyped one: the operator must see BOTH the
	// counted approver and the rejected line with its named reason.
	_, good := j.approval(t, j.roster[0].Pubkey, tNow+1)
	typo := typoApproval(t, j.keys[j.roster[1].Pubkey], j.request, j.roster[1].Pubkey, tNow+2)
	rows := PendingJoins([]Event{j.request.Event, good, typo}, j.state.Params)
	if len(rows) != 1 {
		t.Fatalf("rows = %d, want 1", len(rows))
	}
	row := rows[0]
	if len(row.Rejected) != 1 {
		t.Fatalf("the fixture must produce one rejected approval: %+v", row)
	}

	fetch := func(context.Context, string) ([]PendingJoin, error) { return rows, nil }
	var out bytes.Buffer
	if err := runJoinList(joinListOpts{NodeURL: "http://127.0.0.1:7101"}, &out, fetch); err != nil {
		t.Fatalf("runJoinList: %v", err)
	}
	rendered := out.String()
	for _, want := range []string{
		j.request.ID, // the request id
		j.request.Signer, j.request.RosterPubkey,
		j.npub,
		row.Approvals[0].Approver, // who approved
		row.Missing[0],            // who is missing
		row.Rejected[0].Reason,    // the reason, not merely "rejected"
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("the operator view does not contain %q:\n%s", want, rendered)
		}
	}

	// The JSON view is the same rows, so a script and an operator agree.
	out.Reset()
	if err := runJoinList(joinListOpts{NodeURL: "http://127.0.0.1:7101", JSON: true}, &out, fetch); err != nil {
		t.Fatalf("runJoinList -json: %v", err)
	}
	var decoded []PendingJoin
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("the JSON view does not decode: %v\n%s", err, out.String())
	}
	if len(decoded) != 1 || decoded[0].RequestID != j.request.ID {
		t.Fatalf("the JSON view is not the pending list: %s", out.String())
	}
}

func TestItem6JoinListReportsAGatedNodeByName(t *testing.T) {
	fetch := func(context.Context, string) ([]PendingJoin, error) {
		return nil, fmt.Errorf("%w: joins_not_a_peer: the pending list is served to loopback and the mesh peers only", ErrJoinPendingUnavailable)
	}
	err := runJoinList(joinListOpts{NodeURL: "http://127.0.0.1:7101"}, &bytes.Buffer{}, fetch)
	if !errors.Is(err, ErrJoinPendingUnavailable) {
		t.Fatalf("a gated /joins: err = %v, want %v", err, ErrJoinPendingUnavailable)
	}
	if err == nil || !strings.Contains(err.Error(), "joins_not_a_peer") {
		t.Fatalf("the refusal does not carry the node's named gate: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 4, step 3 -- propose and approve (the same act, two moments).

func TestItem6JoinApproveBindsTheSameRequestAndRefusesANonRosterKey(t *testing.T) {
	j := newJoinFixture(t)
	row := pendingRowFor(t, j)
	fetch := func(context.Context, string) ([]PendingJoin, error) { return []PendingJoin{row}, nil }

	keyPath := filepath.Join(t.TempDir(), "v1", "config", "verdict_key.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])

	pub := &recordingPublisher{}
	var out bytes.Buffer
	// Proposal and approval are the SAME signed object: there is no separate
	// proposal kind in the protocol, so the CLI must not invent one.
	if err := runJoinApproval(joinApprovalOpts{
		KeyPath: keyPath, NodeURL: "http://127.0.0.1:7101", RequestID: j.request.ID,
		Relay: defaultJoinRelay, At: tNow + 1, Proposal: true,
	}, &out, pub.publish, fetch); err != nil {
		t.Fatalf("runJoinApproval (proposal): %v", err)
	}
	if len(pub.events) != 1 || pub.events[0].Kind != KindJoinApprove {
		t.Fatalf("a proposal must be one approval event: %+v", pub.events)
	}
	approval, err := ParseJoinApproval(&pub.events[0])
	if err != nil {
		t.Fatalf("parse the published approval: %v", err)
	}
	if err := approval.Verify(j.request, j.state.Params.Roster()); err != nil {
		t.Fatalf("the approval does not verify against the request: %v", err)
	}
	if !strings.Contains(out.String(), "proposal") {
		t.Fatalf("the proposal output does not name what it is:\n%s", out.String())
	}

	// A non-roster key cannot approve, and nothing is published.
	outsiderSk, outsider := newNostrKey(t)
	outsidePath := filepath.Join(t.TempDir(), "outsider.json")
	writeVerdictKeyFile(t, outsidePath, outsiderSk)
	before := len(pub.events)
	err = runJoinApproval(joinApprovalOpts{
		KeyPath: outsidePath, NodeURL: "http://127.0.0.1:7101", RequestID: j.request.ID,
		Relay: defaultJoinRelay, At: tNow + 2,
	}, &bytes.Buffer{}, pub.publish, fetch)
	if !errors.Is(err, ErrJoinNotRoster) {
		t.Fatalf("an approval by %s (not in the roster): err = %v, want %v", outsider, err, ErrJoinNotRoster)
	}
	if len(pub.events) != before {
		t.Fatalf("a refused approval still published an event")
	}

	// A typed request hash that disagrees with the node's verified request is
	// refused rather than signed: the operator must not bind to a hash they
	// misread from another row.
	err = runJoinApproval(joinApprovalOpts{
		KeyPath: keyPath, NodeURL: "http://127.0.0.1:7101", RequestID: j.request.ID,
		RequestHash: strings.Repeat("00", 32), Relay: defaultJoinRelay, At: tNow + 3,
	}, &bytes.Buffer{}, pub.publish, fetch)
	if !errors.Is(err, ErrJoinApprovalRequestMismatch) {
		t.Fatalf("a mismatched -request-hash: err = %v, want %v", err, ErrJoinApprovalRequestMismatch)
	}
}

// ---------------------------------------------------------------------------
// Acceptance 4, step 4 -- ROUND 2. The relay round cannot be reused.

func TestItem6JoinDigestIsNotTheRelayRoundsSignatureDomain(t *testing.T) {
	j := newJoinFixture(t)
	// The admission the ceremony produced.
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)

	var digestOut bytes.Buffer
	if err := runJoinDigest(joinDigestOpts{PayloadPath: payload}, &digestOut); err != nil {
		t.Fatalf("runJoinDigest: %v", err)
	}
	digestHex := fieldAfter(digestOut.String(), "admission digest")
	if !lowerHex(digestHex, 64) {
		t.Fatalf("the digest output does not carry a 64-hex digest:\n%s", digestOut.String())
	}
	digest, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(digest) != digestHex {
		t.Fatalf("the printed digest %s is not the chain's admission digest %x", digestHex, digest)
	}

	// Each validator signs the digest. The CLI writes the approval the fact
	// carries, and it verifies over the digest.
	var approvals []MembershipApproval
	for i, m := range j.roster {
		keyPath := filepath.Join(t.TempDir(), fmt.Sprintf("v%d.json", i))
		writeVerdictKeyFile(t, keyPath, j.keys[m.Pubkey])
		var out bytes.Buffer
		if err := runJoinSign(joinSignOpts{PayloadPath: payload, KeyPath: keyPath}, &out); err != nil {
			t.Fatalf("runJoinSign for %s: %v", m.Pubkey, err)
		}
		var a MembershipApproval
		line := fieldAfter(out.String(), "approval")
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatalf("the signer output is not an approval JSON object: %v\n%s", err, out.String())
		}
		if a.Pubkey != m.Pubkey {
			t.Fatalf("signed under %s but reported %s", m.Pubkey, a.Pubkey)
		}
		if !schnorrVerifyHash(digest, a.Pubkey, a.Sig) {
			t.Fatalf("%s's round-2 signature does not verify over the admission digest", a.Pubkey)
		}
		approvals = append(approvals, a)
	}

	// THE TRAP. The relay approval (round 1) is a signature over the Nostr
	// event id; the fact's approval is over SHA-256("arena.membership.approval.v2"
	// || admission JSON). They must NOT be interchangeable.
	relay, relayEvent := j.approval(t, j.roster[0].Pubkey, tNow+1)
	if schnorrVerifyHash(digest, relay.Approver, relay.Event.Sig) {
		t.Fatalf("a round-1 relay approval verifies over the admission digest: the two rounds are the same domain")
	}
	eventID, _ := hex.DecodeString(relayEvent.ID)
	if schnorrVerifyHash(eventID, approvals[0].Pubkey, approvals[0].Sig) {
		t.Fatalf("a round-2 admission approval verifies over the request's event id: the two rounds are the same domain")
	}

	// And the fact carrying the round-2 set is accepted by the chain's own
	// parser, while the SAME fact carrying the relay set is refused by name.
	c.Approvals = approvals
	ev, err := BuildMembershipFactEvent(j.keys[j.roster[0].Pubkey], c, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMembershipFact(ev, j.state.Params.Roster()); err != nil {
		t.Fatalf("the chain refuses the round-2 set the CLI produced: %v", err)
	}

	relayOnly := c
	relayOnly.Approvals = []MembershipApproval{{Pubkey: relay.Approver, Sig: relay.Event.Sig}}
	wrong, err := BuildMembershipFactEvent(j.keys[j.roster[0].Pubkey], relayOnly, tNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMembershipFact(wrong, j.state.Params.Roster()); !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("a fact carrying a relay approval: err = %v, want %v", err, ErrMembershipApprovalIncomplete)
	}
}

// TestItem6JoinFactRefusesTheRelayRoundAndLeavesStateByteIdentical is the
// handover's "named refusal, state untouched" rule applied to this item's one
// real trap: pasting round 1 into the fact.
func TestItem6JoinFactRefusesTheRelayRoundAndLeavesStateByteIdentical(t *testing.T) {
	j := newJoinFixture(t)
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)

	// Round 1: a genuine approval of the request, signed by a roster member.
	relay, _ := j.approval(t, j.roster[0].Pubkey, tNow+1)
	approvalPath := filepath.Join(t.TempDir(), "round1.json")
	raw, _ := json.Marshal(MembershipApproval{Pubkey: relay.Approver, Sig: relay.Event.Sig})
	if err := os.WriteFile(approvalPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])
	submit := NewMemorySubmitter()
	var out bytes.Buffer
	err := runJoinFact(joinFactOpts{
		KeyPath: keyPath, PayloadPath: payload, ApprovalPaths: []string{approvalPath},
		AnchorHeight: j.anchor, AnchorHash: j.hash, Submit: true, At: tNow,
	}, &out, submit)
	if !errors.Is(err, ErrJoinApprovalNotOverAdmission) {
		t.Fatalf("a fact carrying the relay round: err = %v, want %v", err, ErrJoinApprovalNotOverAdmission)
	}
	if len(submit.Submissions()) != 0 {
		t.Fatalf("a refused fact was still submitted")
	}

	// The chain refuses the same shape on its own terms, and does so BEFORE any
	// mutation: canonical state and Params must be byte-identical.
	beforeCanonical := string(j.state.canonical())
	beforeParams, _ := json.Marshal(j.state.Params)
	bad := c
	bad.Height = j.anchor
	bad.BlockHash = j.hash
	bad.Approvals = []MembershipApproval{{Pubkey: relay.Approver, Sig: relay.Event.Sig}}
	ev, err := BuildMembershipFactEvent(j.keys[j.roster[0].Pubkey], bad, tNow)
	if err != nil {
		t.Fatal(err)
	}
	env := membershipEnv{} // admission: structural checks only
	if err := j.state.applyMembershipFact(ev, env); !errors.Is(err, ErrMembershipApprovalIncomplete) {
		t.Fatalf("the chain accepted a fact approved by the relay round: %v", err)
	}
	if got := string(j.state.canonical()); got != beforeCanonical {
		t.Fatalf("a refused fact changed State.canonical()")
	}
	afterParams, _ := json.Marshal(j.state.Params)
	if !bytes.Equal(beforeParams, afterParams) {
		t.Fatalf("a refused fact changed json.Marshal(Params):\n before %s\n after  %s", beforeParams, afterParams)
	}
}

// TestItem6JoinFactRefusesAMixedVersionRoundByName pins review §1/M6 on the CLI
// path. A round signed under the OLD admission-digest domain (`v1`) cannot
// verify here, and `arena joinfact` must say WHY -- a validator is running an
// older binary -- rather than reporting the generic
// `join_approval_not_over_admission`, which sends the operator hunting for a
// round-1/round-2 mix-up that is not there.
func TestItem6JoinFactRefusesAMixedVersionRoundByName(t *testing.T) {
	j := newJoinFixture(t)
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)

	// What a validator on a pre-fipsNpub binary signed: the v1 digest.
	legacy, err := c.legacyAdmissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	var approvalPaths []string
	for i, m := range j.roster {
		sig, err := schnorr.Sign(j.keys[m.Pubkey], legacy)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
		path := filepath.Join(t.TempDir(), fmt.Sprintf("legacy-%d.json", i))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		approvalPaths = append(approvalPaths, path)
	}

	keyPath := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])
	submit := NewMemorySubmitter()
	var out bytes.Buffer
	err = runJoinFact(joinFactOpts{
		KeyPath: keyPath, PayloadPath: payload, ApprovalPaths: approvalPaths,
		AnchorHeight: j.anchor, AnchorHash: j.hash, Submit: true, At: tNow,
	}, &out, submit)
	if !errors.Is(err, ErrMembershipApprovalDigestVersion) {
		t.Fatalf("a mixed-version round: err = %v, want %v", err, ErrMembershipApprovalDigestVersion)
	}
	if len(submit.Submissions()) != 0 {
		t.Fatalf("a refused fact was still submitted")
	}
}

// ---------------------------------------------------------------------------
// Acceptance 4, step 5 -- submit the fact, anchored, with the round-2 set.

func TestItem6JoinFactSubmitsTheRoundTwoSetAndTheChainAppliesIt(t *testing.T) {
	j := newJoinFixture(t)
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)

	digest, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	var approvalPaths []string
	for i, m := range j.roster {
		sig, err := schnorr.Sign(j.keys[m.Pubkey], digest)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
		path := filepath.Join(t.TempDir(), fmt.Sprintf("round2-%d.json", i))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		approvalPaths = append(approvalPaths, path)
	}

	submitKey := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, submitKey, j.keys[j.roster[0].Pubkey])
	// The submit-time binding: the fact must admit the joiner that asked. Serve
	// the node's own pending row so the CLI's BindsFact check runs for real.
	rowJSON, err := json.Marshal([]PendingJoin{pendingRowFor(t, j)})
	if err != nil {
		t.Fatal(err)
	}
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/joins" {
			http.NotFound(w, r)
			return
		}
		w.Write(rowJSON)
	}))
	defer nodeSrv.Close()
	submit := NewMemorySubmitter()
	var out bytes.Buffer
	if err := runJoinFact(joinFactOpts{
		KeyPath: submitKey, PayloadPath: payload, ApprovalPaths: approvalPaths,
		AnchorHeight: j.anchor, AnchorHash: j.hash, NodeURL: nodeSrv.URL, Submit: true, At: tNow,
	}, &out, submit); err != nil {
		t.Fatalf("runJoinFact: %v", err)
	}
	submissions := submit.Submissions()
	if len(submissions) != 1 {
		t.Fatalf("submitted %d events, want 1", len(submissions))
	}
	ev := submissions[0]
	if ev.Kind != KindMembership {
		t.Fatalf("submitted kind %d, want the membership fact", ev.Kind)
	}
	if !strings.Contains(out.String(), ev.ID) || !strings.Contains(out.String(), "digest") {
		t.Fatalf("the fact output does not name the event id and the digest:\n%s", out.String())
	}

	// The chain's own parser accepts the submitted event, and the delivery gate
	// applies it: the legacy set materialises, the new cohort is appended and the
	// top-level key repoints.
	parsed, err := ParseMembershipFact(&ev, j.state.Params.Roster())
	if err != nil {
		t.Fatalf("the submitted fact does not parse: %v", err)
	}
	if parsed.CohortID != c.CohortID || parsed.RequestID != j.request.ID {
		t.Fatalf("the submitted fact names %s/%s, want %s/%s", parsed.CohortID, parsed.RequestID, c.CohortID, j.request.ID)
	}
	withSeam(t, j.lookup())
	if err := j.state.applyMembershipFact(&ev, j.env()); err != nil {
		t.Fatalf("apply the submitted fact: %v", err)
	}
	if groupKeyX(j.state.Params.GroupKey) != groupKeyX(c.GroupKey) {
		t.Fatalf("the chain did not repoint to the new cohort's key")
	}
	found := false
	for _, m := range j.state.Params.Validators {
		if m.Pubkey == j.joiner {
			found = true
		}
	}
	if !found {
		t.Fatalf("the joiner is not in the committed roster after the fact")
	}
}

func TestItem6JoinFactRefusesAPayloadThatCarriesSubmissionFields(t *testing.T) {
	j := newJoinFixture(t)
	c := j.defaultFactContent(t) // carries approvals + anchor by construction
	c.RequestID = j.request.ID
	raw, _ := json.Marshal(c)
	path := filepath.Join(t.TempDir(), "payload.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])
	err := runJoinFact(joinFactOpts{
		KeyPath: keyPath, PayloadPath: path, AnchorHeight: j.anchor, AnchorHash: j.hash, At: tNow,
	}, &bytes.Buffer{}, NewMemorySubmitter())
	if !errors.Is(err, ErrJoinPayloadInvalid) {
		t.Fatalf("a payload carrying approvals/anchor: err = %v, want %v", err, ErrJoinPayloadInvalid)
	}
}

func TestItem6JoinFactRefusesAMissingAnchor(t *testing.T) {
	j := newJoinFixture(t)
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)
	keyPath := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])
	err := runJoinFact(joinFactOpts{KeyPath: keyPath, PayloadPath: payload, At: tNow}, &bytes.Buffer{}, NewMemorySubmitter())
	if !errors.Is(err, ErrJoinAnchorMissing) {
		t.Fatalf("no anchor and no RPC: err = %v, want %v", err, ErrJoinAnchorMissing)
	}
}

// TestItem6JoinFactAnchorsToTheNodesTip proves the CLI reads the anchor the
// same way the chain will: the tip is the PARENT of the block that carries the
// fact, and the hash is lower-cased because the block store prints it upper.
func TestItem6JoinFactAnchorsToTheNodesTip(t *testing.T) {
	j := newJoinFixture(t)
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)
	digest, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	var approvalPaths []string
	for i, m := range j.roster {
		sig, _ := schnorr.Sign(j.keys[m.Pubkey], digest)
		raw, _ := json.Marshal(MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
		path := filepath.Join(t.TempDir(), fmt.Sprintf("a%d.json", i))
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		approvalPaths = append(approvalPaths, path)
	}

	const blockHash = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/status":
			fmt.Fprint(w, `{"result":{"sync_info":{"latest_block_height":"42"}}}`)
		case r.URL.Path == "/block":
			if r.URL.Query().Get("height") != "42" {
				t.Errorf("the CLI asked for block %q, want the tip 42", r.URL.Query().Get("height"))
			}
			fmt.Fprintf(w, `{"result":{"block_id":{"hash":%q}}}`, blockHash)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	keyPath := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])
	outPath := filepath.Join(t.TempDir(), "fact.json")
	var out bytes.Buffer
	if err := runJoinFact(joinFactOpts{
		KeyPath: keyPath, PayloadPath: payload, ApprovalPaths: approvalPaths,
		RPCURLs: []string{srv.URL}, OutPath: outPath, At: tNow,
	}, &out, NewMemorySubmitter()); err != nil {
		t.Fatalf("runJoinFact with an RPC anchor: %v", err)
	}
	if !strings.Contains(out.String(), "42") || !strings.Contains(out.String(), strings.ToLower(blockHash)) {
		t.Fatalf("the fact is not anchored to the node's tip:\n%s", out.String())
	}
	// The built event itself carries the tip as its anchor, lower-cased (the
	// block store prints UPPER case and the fact's schema demands lower).
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("the fact was not written: %v", err)
	}
	var ev Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	var content MembershipFactContent
	if err := json.Unmarshal([]byte(ev.Content), &content); err != nil {
		t.Fatal(err)
	}
	if content.Height != 42 || content.BlockHash != strings.ToLower(blockHash) {
		t.Fatalf("the fact is anchored to %d/%s, want 42/%s", content.Height, content.BlockHash, strings.ToLower(blockHash))
	}
}

func TestItem6JoinFactRefusesAFactThatAdmitsAnotherJoiner(t *testing.T) {
	j := newJoinFixture(t)
	row := pendingRowFor(t, j)
	rawRows, err := json.Marshal([]PendingJoin{row})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/joins" {
			http.NotFound(w, r)
			return
		}
		w.Write(rawRows)
	}))
	defer srv.Close()

	// A payload that names the request but admits somebody else: the approvals
	// are genuine over this digest, so only the pending-row binding can catch it.
	c := j.defaultFactContent(t)
	c.RequestID = j.request.ID
	_, other := newNostrKey(t)
	c.Members = []ValidatorKey{{Pubkey: j.roster[0].Pubkey, Name: "v1", Index: 1}, {Pubkey: other, Name: "v9", Index: 2}}
	payload := admissionPayloadFile(t, t.TempDir(), "payload.json", c)
	digest, err := c.admissionDigest()
	if err != nil {
		t.Fatal(err)
	}
	var approvalPaths []string
	for i, m := range j.roster {
		sig, _ := schnorr.Sign(j.keys[m.Pubkey], digest)
		blob, _ := json.Marshal(MembershipApproval{Pubkey: m.Pubkey, Sig: hex.EncodeToString(sig.Serialize())})
		path := filepath.Join(t.TempDir(), fmt.Sprintf("a%d.json", i))
		if err := os.WriteFile(path, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		approvalPaths = append(approvalPaths, path)
	}
	keyPath := filepath.Join(t.TempDir(), "v1.json")
	writeVerdictKeyFile(t, keyPath, j.keys[j.roster[0].Pubkey])

	submit := NewMemorySubmitter()
	err = runJoinFact(joinFactOpts{
		KeyPath: keyPath, PayloadPath: payload, ApprovalPaths: approvalPaths,
		AnchorHeight: j.anchor, AnchorHash: j.hash, NodeURL: srv.URL, Submit: true, At: tNow,
	}, &bytes.Buffer{}, submit)
	if !errors.Is(err, ErrJoinFactRequestMismatch) {
		t.Fatalf("a fact admitting %s for %s's request: err = %v, want %v", other, j.joiner, err, ErrJoinFactRequestMismatch)
	}
	if len(submit.Submissions()) != 0 {
		t.Fatalf("a fact that does not admit the joiner was still submitted")
	}
}

// fieldAfter reads the first line beginning with label and returns everything
// after the label and its colon, trimmed. The CLI prints one value per line
// ("admission digest: <hex>", "approval: {json}") so this is exact.
func fieldAfter(rendered, label string) string {
	for _, line := range strings.Split(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, label) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, label))
		return strings.TrimSpace(strings.TrimPrefix(rest, ":"))
	}
	return ""
}
