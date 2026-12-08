package main

// The operator surface for the join flow (spec §1 ITEM 6, half A).
//
// Item 5 built the wire format, the parsers and the observer's store, but no
// command drove them: the runbook described a flow whose commands did not
// exist, and it never described the SECOND signing round. This file is that
// surface, and it is deliberately thin -- every cryptographic decision stays in
// joinrequest.go / membershipfact.go, so the CLI and the chain cannot disagree
// about what a request, an approval or a fact IS.
//
// THE TWO ROUNDS, because this is the trap the runbook omitted:
//
//	round 1 (kind 1456, `arena joinpropose` / `arena joinapprove`)
//	    a Nostr event whose signature is over the EVENT ID. Its content binds
//	    the request id and the SHA-256 of the request's own content. It
//	    authorises running the ceremony, and the CHAIN NEVER READS IT: the join
//	    kinds are relay-only, decodeTx refuses them, and nothing in CheckTx or
//	    FinalizeBlock looks at them. Its only binding is operator discipline.
//
//	round 2 (`arena joindigest` / `arena joinsign`)
//	    a BIP-340 signature over SHA-256("arena.membership.approval.v3" ||
//	    admission JSON), which covers the cohort id, the members in declared
//	    order (each member INCLUDING its committed fipsNpub), threshold, max,
//	    GROUP KEY, frostPublic, request id and -- when the fact rotates it --
//	    the mint bundle -- values
//	    that do not exist until the ceremony has run. This is the set the
//	    membership fact carries, and the chain refuses a fact carrying anything
//	    else (`membership_approval_incomplete: … did not sign this admission`).
//
//	    THE TAG IS VERSIONED: it is `v3` because the covered byte set gained the
//	    optional mint bundle (after `fipsNpub`, which made it `v2`). Bumping it
//	    changed every digest, so any in-flight round must be re-run. A round
//	    signed under an older tag (`v2`, `v1`) is refused BY NAME
//	    (`membership_approval_digest_version`) rather than as an opaque
//	    signature mismatch, so a mixed-version round says why.
//
// The two are not interchangeable, and `arena joinfact` refuses a round-1
// signature by name (ErrJoinApprovalNotOverAdmission) instead of submitting a
// fact the chain will refuse a block later.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// defaultJoinRelay is the programme's relay, named once so the CLI and the
// bootstrap cannot drift. It is a VALUE, not a security decision: the relay is
// transport and discovery only, and nothing it carries is authority.
const defaultJoinRelay = "wss://relay.playday.it"

// joinHTTPTimeout bounds one operator HTTP call to a validator's mesh listener,
// and one anchor read from its CometBFT RPC.
const joinHTTPTimeout = 10 * time.Second

var (
	// ErrJoinKeyUnreadable: the verdict key file could not be read, or is not
	// the shape `arena keygen` writes. Refused before anything is built.
	ErrJoinKeyUnreadable = errors.New("join_key_unreadable")
	// ErrJoinPayloadInvalid: the admission payload is unreadable or malformed.
	// A malformed payload is refused BEFORE a validator signs it.
	ErrJoinPayloadInvalid = errors.New("join_payload_invalid")
	// ErrJoinApprovalUnreadable: an approval file could not be read or is not
	// an approval object (or an array of them).
	ErrJoinApprovalUnreadable = errors.New("join_approval_unreadable")
	// ErrJoinApprovalNotOverAdmission: a supplied approval does not verify over
	// the admission digest. This is the round-1-pasted-into-round-2 trap, and
	// it is its own name so the operator is told WHICH round is wrong.
	ErrJoinApprovalNotOverAdmission = errors.New("join_approval_not_over_admission")
	// ErrJoinApprovalDuplicate: the same pubkey approved twice. The fact's own
	// validation refuses this; the CLI catches it before submitting.
	ErrJoinApprovalDuplicate = errors.New("join_approval_duplicate")
	// ErrJoinPendingUnavailable: the pending list could not be read. The
	// message carries the node's own refusal (e.g. joins_not_a_peer).
	ErrJoinPendingUnavailable = errors.New("join_pending_unavailable")
	// ErrJoinRequestNotFound: the named request is not in the node's pending
	// list. An operator about to sign must not approve a request the node has
	// not verified.
	ErrJoinRequestNotFound = errors.New("join_request_not_found")
	// ErrJoinAnchorMissing: no anchor was given and no RPC was named to read
	// one from. The fact is unanchored without it.
	ErrJoinAnchorMissing = errors.New("join_anchor_missing")
	// ErrJoinAnchorUnreadable: the RPC answered, but not with a usable tip.
	ErrJoinAnchorUnreadable = errors.New("join_anchor_unreadable")
	// ErrJoinRelayPublishFailed: the event could not be published. Named
	// separately from a build failure: an unpublished proposal is a transport
	// problem, not a bad request.
	ErrJoinRelayPublishFailed = errors.New("join_relay_publish_failed")
	// ErrJoinSubmitFailed: the fact was built but the chain did not accept it
	// into a mempool. The submitter's message carries the app's own reason.
	ErrJoinSubmitFailed = errors.New("join_submit_failed")
	// ErrJoinOutputUnwritable: -out could not be written.
	ErrJoinOutputUnwritable = errors.New("join_output_unwritable")
)

// joinPublishFunc publishes one signed event to one relay. It is a function
// type so every command can be exercised without a socket.
type joinPublishFunc func(ctx context.Context, relayURL string, ev *Event) error

// joinPendingFetch reads a node's pending list. Same reason: the operator view
// is exercised in tests against the row the node would serve.
type joinPendingFetch func(ctx context.Context, nodeURL string) ([]PendingJoin, error)

// ---------------------------------------------------------------------------
// Option types. One per command, so the parsing wrapper stays trivial and the
// behaviour stays testable.

type joinRequestOpts struct {
	KeyPath  string
	FIPSNpub string
	Relay    string
	At       int64
}

type joinListOpts struct {
	NodeURL string
	JSON    bool
}

type joinApprovalOpts struct {
	KeyPath     string
	NodeURL     string
	RequestID   string
	RequestHash string
	Relay       string
	At          int64
	// Proposal names the FIRST approval of a round. The protocol has no
	// separate proposal kind: the proposal IS this validator's approval of the
	// same request, and the banner is the only difference.
	Proposal bool
}

type joinDigestOpts struct {
	PayloadPath string
}

type joinSignOpts struct {
	PayloadPath string
	KeyPath     string
	OutPath     string
}

type joinFactOpts struct {
	KeyPath       string
	PayloadPath   string
	ApprovalPaths []string
	AnchorHeight  int64
	AnchorHash    string
	RPCURLs       []string
	// NodeURL, when set, is the mesh listener whose pending list the fact is
	// checked against before it is signed: PendingJoin.BindsFact is the
	// submit-time binding of "this fact admits the joiner that asked", and a
	// validator that cannot check it should see that stated, not assumed.
	NodeURL string
	Submit  bool
	OutPath string
	At      int64
}

// ---------------------------------------------------------------------------
// Commands.

// runJoinRequest builds and publishes one kind-1455 request under the joiner's
// own key, then prints the event id and the FIPS npub. There is deliberately no
// flag for the roster pubkey: it IS the signing key, and BuildJoinRequestEvent
// refuses any other value.
func runJoinRequest(opts joinRequestOpts, out io.Writer, publish joinPublishFunc) error {
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return err
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildJoinRequestEvent(sk, NostrPubkeyHex(sk), opts.FIPSNpub, at)
	if err != nil {
		return err
	}
	// Prove our own output with the parser the validators will run, rather than
	// printing an event whose shape only the builder believes in.
	req, err := ParseJoinRequest(ev)
	if err != nil {
		return fmt.Errorf("%w: the request this CLI built does not parse: %v", ErrJoinPayloadInvalid, err)
	}
	if publish == nil {
		return fmt.Errorf("%w: no relay publisher", ErrJoinRelayPublishFailed)
	}
	if err := publish(context.Background(), opts.Relay, ev); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrJoinRelayPublishFailed, opts.Relay, err)
	}
	fmt.Fprintf(out, "join request published to %s\n", opts.Relay)
	fmt.Fprintf(out, "  event id      : %s\n", req.ID)
	fmt.Fprintf(out, "  request hash  : %s\n", req.RequestHash())
	fmt.Fprintf(out, "  roster pubkey : %s\n", req.RosterPubkey)
	fipsNpub, err := req.FIPSNpub()
	if err != nil {
		return fmt.Errorf("%w: the request this CLI built carries an unusable fips_pubkey: %v", ErrJoinPayloadInvalid, err)
	}
	fmt.Fprintf(out, "  fips npub     : %s\n", fipsNpub)
	fmt.Fprintf(out, "  at            : %d\n", req.At)
	fmt.Fprintf(out, "Exchange the fips npub with every validator; it is what they add to their ACL.\n")
	return nil
}

// runJoinList renders the operator's pending view.
func runJoinList(opts joinListOpts, out io.Writer, fetch joinPendingFetch) error {
	if fetch == nil {
		fetch = httpPendingFetch
	}
	rows, err := fetch(context.Background(), opts.NodeURL)
	if err != nil {
		return err
	}
	if opts.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "no pending join requests")
		return nil
	}
	fmt.Fprintf(out, "pending join requests: %d\n", len(rows))
	for _, row := range rows {
		fmt.Fprintln(out)
		fmt.Fprintf(out, "request    %s\n", row.RequestID)
		fmt.Fprintf(out, "signer     %s\n", row.Signer)
		fmt.Fprintf(out, "roster     %s\n", row.RosterPubkey)
		fmt.Fprintf(out, "fips_npub  %s\n", row.FIPSNpub)
		fmt.Fprintf(out, "request_hash %s\n", row.RequestHash)
		fmt.Fprintf(out, "at         %d\n", row.At)
		total := len(row.Approvals) + len(row.Missing)
		approved := make([]string, 0, len(row.Approvals))
		for _, a := range row.Approvals {
			approved = append(approved, a.Approver)
		}
		fmt.Fprintf(out, "approved   %d/%d %s\n", len(row.Approvals), total, strings.Join(approved, " "))
		if len(row.Missing) == 0 {
			fmt.Fprintf(out, "missing    none\n")
		} else {
			fmt.Fprintf(out, "missing    %s\n", strings.Join(row.Missing, " "))
		}
		for _, rejected := range row.Rejected {
			fmt.Fprintf(out, "rejected   %s: %s\n", rejected.Approver, rejected.Reason)
		}
		fmt.Fprintf(out, "complete   %t\n", row.Complete)
	}
	return nil
}

// runJoinApproval publishes one validator's kind-1456 approval of the named
// request: the two-step model's proposal (the first one) and approval (the rest)
// are the same signed object.
func runJoinApproval(opts joinApprovalOpts, out io.Writer, publish joinPublishFunc, find joinPendingFetch) error {
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return err
	}
	if find == nil {
		find = httpPendingFetch
	}
	if opts.RequestID == "" {
		return fmt.Errorf("%w: -request is required", ErrJoinRequestNotFound)
	}
	rows, err := find(context.Background(), opts.NodeURL)
	if err != nil {
		return err
	}
	var row *PendingJoin
	for i := range rows {
		if rows[i].RequestID == opts.RequestID {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		return fmt.Errorf("%w: %s is not pending on %s", ErrJoinRequestNotFound, opts.RequestID, opts.NodeURL)
	}
	// The node's row is a VERIFIED record (the observer parsed and verified the
	// event before retaining it). Recompute the content hash from its four
	// fields: it is a pure function, so this both checks the row and gives the
	// approval the value the chain will compare.
	req := &JoinRequest{
		ID: row.RequestID, Signer: row.Signer, RosterPubkey: row.RosterPubkey,
		FIPSPubkey: row.FIPSPubkey, At: row.At,
	}
	if row.RequestHash == "" || req.RequestHash() != row.RequestHash {
		return fmt.Errorf("%w: the node's row carries request hash %q, the request's content hashes to %q",
			ErrJoinApprovalRequestMismatch, row.RequestHash, req.RequestHash())
	}
	if opts.RequestHash != "" && opts.RequestHash != req.RequestHash() {
		return fmt.Errorf("%w: -request-hash %s, the request's content hashes to %s",
			ErrJoinApprovalRequestMismatch, opts.RequestHash, req.RequestHash())
	}
	approver := NostrPubkeyHex(sk)
	if !approvalRoundWaitsOn(row, approver) {
		return fmt.Errorf("%w: %s is not a member of the chain's current roster for this request", ErrJoinNotRoster, approver)
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	ev, err := BuildJoinApprovalEvent(sk, req, at)
	if err != nil {
		return err
	}
	if publish == nil {
		return fmt.Errorf("%w: no relay publisher", ErrJoinRelayPublishFailed)
	}
	if err := publish(context.Background(), opts.Relay, ev); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrJoinRelayPublishFailed, opts.Relay, err)
	}
	approval, err := ParseJoinApproval(ev)
	if err != nil {
		return fmt.Errorf("%w: the approval this CLI built does not parse: %v", ErrJoinPayloadInvalid, err)
	}
	if opts.Proposal {
		fmt.Fprintf(out, "proposal published: %s proposes to admit %s\n", approver, row.RosterPubkey)
	} else {
		fmt.Fprintf(out, "approval published: %s approves %s\n", approver, row.RosterPubkey)
	}
	fmt.Fprintf(out, "  approval id   : %s\n", approval.ID)
	fmt.Fprintf(out, "  request id    : %s\n", approval.RequestID)
	fmt.Fprintf(out, "  request hash  : %s\n", approval.RequestHash)
	fmt.Fprintf(out, "  approver      : %s\n", approval.Approver)
	fmt.Fprintf(out, "Every OTHER validator must publish an approval of the SAME request id.\n")
	fmt.Fprintf(out, "This approves the REQUEST; it is not the round-2 signature the fact carries.\n")
	return nil
}

// approvalRoundWaitsOn reports whether pubkey is one of the roster members the
// round is still waiting on, or one that has already approved. A key that is in
// neither cannot be in the chain's roster: Missing lists every unapproved
// roster member, so a non-member appears nowhere.
func approvalRoundWaitsOn(row *PendingJoin, pubkey string) bool {
	for _, a := range row.Approvals {
		if a.Approver == pubkey {
			return true
		}
	}
	for _, m := range row.Missing {
		if m == pubkey {
			return true
		}
	}
	return false
}

// runJoinDigest prints the admission digest a validator is asked to sign.
func runJoinDigest(opts joinDigestOpts, out io.Writer) error {
	c, err := loadAdmissionPayload(opts.PayloadPath)
	if err != nil {
		return err
	}
	digest, err := c.admissionDigest()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJoinPayloadInvalid, err)
	}
	fmt.Fprintf(out, "admission digest: %s\n", hex.EncodeToString(digest))
	fmt.Fprintf(out, "cohort: %s\n", c.CohortID)
	fmt.Fprintf(out, "request: %s\n", c.RequestID)
	fmt.Fprintf(out, "covers: schema, cohortId, members (declared order), threshold, max, groupKey, frostPublic, requestId, and the mint bundle when the fact rotates it\n")
	fmt.Fprintf(out, "excludes: height and blockHash (the submitter chooses the anchor after the round)\n")
	fmt.Fprintf(out, "Every validator must print this SAME digest; compare it across hosts before signing.\n")
	return nil
}

// runJoinSign signs the admission digest and prints the approval the fact
// carries.
func runJoinSign(opts joinSignOpts, out io.Writer) error {
	c, err := loadAdmissionPayload(opts.PayloadPath)
	if err != nil {
		return err
	}
	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return err
	}
	digest, err := c.admissionDigest()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJoinPayloadInvalid, err)
	}
	sig, err := schnorr.Sign(sk, digest)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJoinPayloadInvalid, err)
	}
	approval := MembershipApproval{Pubkey: NostrPubkeyHex(sk), Sig: hex.EncodeToString(sig.Serialize())}
	raw, err := json.Marshal(approval)
	if err != nil {
		return err
	}
	if opts.OutPath != "" {
		if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o700); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrJoinOutputUnwritable, opts.OutPath, err)
		}
		if err := os.WriteFile(opts.OutPath, raw, 0o600); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrJoinOutputUnwritable, opts.OutPath, err)
		}
	}
	fmt.Fprintf(out, "admission digest: %s\n", hex.EncodeToString(digest))
	fmt.Fprintf(out, "approval: %s\n", raw)
	fmt.Fprintf(out, "signed by %s over the ADMISSION digest (round 2), not over the relay request (round 1)\n", approval.Pubkey)
	if opts.OutPath != "" {
		fmt.Fprintf(out, "approval written to %s\n", opts.OutPath)
	}
	return nil
}

// runJoinFact assembles the kind-1453 fact from the payload and the round-2
// approvals, anchors it, and (with -submit) submits it through the validators'
// loopback RPC.
func runJoinFact(opts joinFactOpts, out io.Writer, submitter Submitter) error {
	c, err := loadAdmissionPayload(opts.PayloadPath)
	if err != nil {
		return err
	}
	digest, err := c.admissionDigest()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJoinPayloadInvalid, err)
	}

	height, hash := opts.AnchorHeight, opts.AnchorHash
	if height <= 0 || hash == "" {
		if len(opts.RPCURLs) == 0 {
			return fmt.Errorf("%w: pass -anchor-height and -anchor-hash, or -rpc to read the node's tip", ErrJoinAnchorMissing)
		}
		height, hash, err = readAnchorFromRPC(context.Background(), opts.RPCURLs[0])
		if err != nil {
			return err
		}
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	if height <= 0 || !lowerHex(hash, 64) {
		return fmt.Errorf("%w: height %d hash %q", ErrJoinAnchorUnreadable, height, hash)
	}

	approvals, err := loadJoinApprovals(opts.ApprovalPaths)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, a := range approvals {
		if !lowerHex(a.Pubkey, 64) || !lowerHex(a.Sig, 128) {
			return fmt.Errorf("%w: %q/%q is not a 64-hex pubkey with a 64-byte signature", ErrJoinApprovalUnreadable, a.Pubkey, a.Sig)
		}
		if seen[a.Pubkey] {
			return fmt.Errorf("%w: %s", ErrJoinApprovalDuplicate, a.Pubkey)
		}
		seen[a.Pubkey] = true
		// THE ROUND CHECK. A relay approval signs the request's event id and
		// cannot verify here; neither can any other 32-byte value a validator
		// was asked to sign elsewhere in the protocol.
		if !schnorrVerifyHash(digest, a.Pubkey, a.Sig) {
			// A MIXED-VERSION ROUND is refused BY NAME here too, so the
			// operator gets the version signal at the EARLIEST point instead
			// of being sent to look for a round-1/round-2 mix-up that is not
			// there. The older digests are computed only to name the cause;
			// nothing over one is ever accepted. See membershipfact.go.
			for _, l := range c.legacyApprovalDigests() {
				if schnorrVerifyHash(l.Digest, a.Pubkey, a.Sig) {
					return fmt.Errorf("%w: %s signed the %s admission digest; this build signs and checks %s, so a validator is running an older binary and the round must be re-run",
						ErrMembershipApprovalDigestVersion, a.Pubkey, l.Tag, membershipApprovalDomain)
				}
			}
			return fmt.Errorf("%w: %s's signature does not verify over the admission digest %x; "+
				"round 1 approves the request (arena joinapprove) and round 2 signs this admission (arena joinsign)",
				ErrJoinApprovalNotOverAdmission, a.Pubkey, digest)
		}
	}

	sk, err := loadJoinKey(opts.KeyPath)
	if err != nil {
		return err
	}
	// THE SUBMIT-TIME BINDING (Item 5's BindsFact, which Item 5 left for this
	// CLI to call). It is deliberately NOT in the state transition: "this node
	// has seen that request on the relay" is node-local, and a node-local input
	// inside a transition is the consensus split LESSONS §2 records. It belongs
	// here, before the submitter signs, so a fact cannot be assembled for one
	// request and submitted as another.
	if opts.NodeURL != "" {
		rows, ferr := httpPendingFetch(context.Background(), opts.NodeURL)
		if ferr != nil {
			return ferr
		}
		var row *PendingJoin
		for i := range rows {
			if rows[i].RequestID == c.RequestID {
				row = &rows[i]
				break
			}
		}
		if row == nil {
			return fmt.Errorf("%w: request %s is not pending on %s", ErrJoinRequestNotFound, c.RequestID, opts.NodeURL)
		}
		if berr := row.BindsFact(c); berr != nil {
			return berr
		}
	} else {
		fmt.Fprintf(out, "note: -node not given, so the fact was not checked against a pending row (BindsFact)\n")
	}
	at := opts.At
	if at <= 0 {
		at = time.Now().Unix()
	}
	c.Height = height
	c.BlockHash = hash
	c.Approvals = approvals
	ev, err := BuildMembershipFactEvent(sk, *c, at)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "membership fact built\n")
	fmt.Fprintf(out, "  cohort      : %s\n", c.CohortID)
	fmt.Fprintf(out, "  request     : %s\n", c.RequestID)
	fmt.Fprintf(out, "  anchor      : height %d hash %s\n", c.Height, c.BlockHash)
	fmt.Fprintf(out, "  approvals   : %d over admission digest %s\n", len(c.Approvals), hex.EncodeToString(digest))
	fmt.Fprintf(out, "  signer      : %s\n", NostrPubkeyHex(sk))
	fmt.Fprintf(out, "  event id    : %s\n", ev.ID)

	if opts.OutPath != "" {
		raw, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o700); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrJoinOutputUnwritable, opts.OutPath, err)
		}
		if err := os.WriteFile(opts.OutPath, raw, 0o600); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrJoinOutputUnwritable, opts.OutPath, err)
		}
		fmt.Fprintf(out, "  written     : %s\n", opts.OutPath)
	}
	if !opts.Submit {
		fmt.Fprintf(out, "not submitted: pass -submit to broadcast it through the validators' loopback RPC\n")
		return nil
	}
	if submitter == nil {
		if len(opts.RPCURLs) == 0 {
			return fmt.Errorf("%w: -submit needs at least one -rpc endpoint", ErrJoinSubmitFailed)
		}
		submitter = RPCSubmitter{URLs: opts.RPCURLs, Timeout: joinHTTPTimeout}
	}
	res, err := submitter.SubmitEvent(context.Background(), *ev)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJoinSubmitFailed, err)
	}
	fmt.Fprintf(out, "submitted: tx %s", res.TxHash)
	if res.Height > 0 {
		fmt.Fprintf(out, " at height %d", res.Height)
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "The fact must land in the NEXT block (anchor = its parent). If the anchor goes stale,\n")
	fmt.Fprintf(out, "re-run this command: the admission digest does not cover the anchor, so nothing is re-signed.\n")
	return nil
}

// ---------------------------------------------------------------------------
// Payload, approvals, key and anchor I/O.

// loadJoinKey reads the validator's verdict key.
func loadJoinKey(path string) (*btcec.PrivateKey, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: -key is required", ErrJoinKeyUnreadable)
	}
	sk, err := loadVerdictKey(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrJoinKeyUnreadable, path, err)
	}
	return sk, nil
}

// loadAdmissionPayload reads and validates a fact PAYLOAD: the fields the
// admission digest covers, and nothing chosen at submission time.
func loadAdmissionPayload(path string) (*MembershipFactContent, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrJoinPayloadInvalid, path, err)
	}
	var c MembershipFactContent
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrJoinPayloadInvalid, path, err)
	}
	if len(c.Approvals) != 0 || c.Height != 0 || c.BlockHash != "" {
		return nil, fmt.Errorf("%w: %s carries approvals, height or blockHash; "+
			"the approvals are the round-2 set (-approval) and the anchor is chosen at submission (-anchor-height/-anchor-hash)",
			ErrJoinPayloadInvalid, path)
	}
	// The schema is normalised the same way the builder and admissionDigest
	// normalise it, but a payload that NAMES another version is refused: it was
	// produced by something else and signing it as v1 would be a lie.
	if c.Schema == "" {
		c.Schema = MembershipFactSchema
	}
	if err := c.checkPayload(); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrJoinPayloadInvalid, path, err)
	}
	return &c, nil
}

// loadJoinApprovals reads one or more approval files. Each file may hold one
// MembershipApproval object or an array of them, so a round can be exchanged as
// one file per validator or one collected file.
func loadJoinApprovals(paths []string) ([]MembershipApproval, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: no -approval file given", ErrJoinApprovalUnreadable)
	}
	var out []MembershipApproval
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrJoinApprovalUnreadable, path, err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmed, "[") {
			var list []MembershipApproval
			if err := json.Unmarshal(raw, &list); err != nil {
				return nil, fmt.Errorf("%w: %s: %v", ErrJoinApprovalUnreadable, path, err)
			}
			out = append(out, list...)
			continue
		}
		var one MembershipApproval
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrJoinApprovalUnreadable, path, err)
		}
		out = append(out, one)
	}
	return out, nil
}

// readAnchorFromRPC reads the node's tip and returns it as the fact's anchor:
// the tip is the PARENT of the block that will carry the fact.
func readAnchorFromRPC(ctx context.Context, rpcURL string) (int64, string, error) {
	base := strings.TrimRight(rpcURL, "/")
	statusURL := base + "/status"
	var status struct {
		Result struct {
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := joinGetJSON(ctx, statusURL, &status); err != nil {
		return 0, "", fmt.Errorf("%w: %s: %v", ErrJoinAnchorUnreadable, statusURL, err)
	}
	height, err := strconv.ParseInt(strings.TrimSpace(status.Result.SyncInfo.LatestBlockHeight), 10, 64)
	if err != nil || height <= 0 {
		return 0, "", fmt.Errorf("%w: %s reports latest_block_height %q", ErrJoinAnchorUnreadable, statusURL, status.Result.SyncInfo.LatestBlockHeight)
	}
	blockURL := base + "/block?height=" + url.QueryEscape(strconv.FormatInt(height, 10))
	var block struct {
		Result struct {
			BlockID struct {
				Hash string `json:"hash"`
			} `json:"block_id"`
		} `json:"result"`
	}
	if err := joinGetJSON(ctx, blockURL, &block); err != nil {
		return 0, "", fmt.Errorf("%w: %s: %v", ErrJoinAnchorUnreadable, blockURL, err)
	}
	hash := strings.ToLower(strings.TrimSpace(block.Result.BlockID.Hash))
	if !lowerHex(hash, 64) {
		return 0, "", fmt.Errorf("%w: %s reports block hash %q", ErrJoinAnchorUnreadable, blockURL, block.Result.BlockID.Hash)
	}
	return height, hash, nil
}

// getJSON reads one CometBFT RPC answer. It refuses a non-200 rather than
// decoding an error body as a result.
func joinGetJSON(ctx context.Context, url string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := joinHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, target)
}

// httpPendingFetch is the production reader of a node's /joins surface. The
// route is gated to loopback and the mesh peers, so a 403 carries the node's
// named refusal and is reported verbatim: "run it from a validator host" is the
// fix, and the operator must see that, not "HTTP 403".
func httpPendingFetch(ctx context.Context, nodeURL string) ([]PendingJoin, error) {
	target := strings.TrimRight(nodeURL, "/") + "/joins"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrJoinPendingUnavailable, err)
	}
	resp, err := joinHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrJoinPendingUnavailable, target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrJoinPendingUnavailable, target, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s: HTTP %d: %s", ErrJoinPendingUnavailable, target, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rows []PendingJoin
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("%w: %s is not the pending list: %v", ErrJoinPendingUnavailable, target, err)
	}
	return rows, nil
}

// publishJoinEvent is the production relay publisher: one short-lived
// connection, one event, and the relay's own OK. It is not the long-lived
// publisher the node runs -- an operator command has no retry duty beyond
// telling the truth.
func publishJoinEvent(ctx context.Context, relayURL string, ev *Event) error {
	client, err := DialRelay(ctx, relayURL)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(ctx, 2*publishAckTimeout)
	defer cancel()
	return client.Publish(ctx, ev)
}

var joinHTTPClient = &http.Client{Timeout: joinHTTPTimeout}

// meshURLFor is the loopback URL of validator i's mesh listener, the address the
// operator's own command runs against.
func meshURLFor(meshHost string, idx int) string {
	return "http://" + net.JoinHostPort(meshHost, strconv.Itoa(httpPort(idx-1)))
}

// ---------------------------------------------------------------------------
// Flag parsing. Each wrapper is thin: parse, run, report by name.

func cmdJoinRequest(args []string) {
	fs := flag.NewFlagSet("joinrequest", flag.ExitOnError)
	key := fs.String("key", "", "this machine's verdict key file (the roster identity that signs the request)")
	fipsNpub := fs.String("fips-npub", "", "this machine's FIPS npub (fipsctl pub), the identity the membership fact commits and every validator admits")
	relay := fs.String("relay", defaultJoinRelay, "relay to publish the request to")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	fs.Parse(args)
	if *key == "" || *fipsNpub == "" {
		joinFatal("joinrequest", fmt.Errorf("%w: -key and -fips-npub are required", ErrJoinKeyUnreadable))
	}
	err := runJoinRequest(joinRequestOpts{KeyPath: *key, FIPSNpub: *fipsNpub, Relay: *relay, At: *at},
		os.Stdout, publishJoinEvent)
	if err != nil {
		joinFatal("joinrequest", err)
	}
}

func cmdJoinList(args []string) {
	fs := flag.NewFlagSet("joinlist", flag.ExitOnError)
	idx := fs.Int("i", 1, "validator number whose mesh listener to read")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at (its FIPS address on a deployed node)")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	asJSON := fs.Bool("json", false, "print the pending rows as JSON")
	fs.Parse(args)
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	if err := runJoinList(joinListOpts{NodeURL: target, JSON: *asJSON}, os.Stdout, httpPendingFetch); err != nil {
		joinFatal("joinlist", err)
	}
}

func cmdJoinPropose(args []string) {
	joinApprovalCommand("joinpropose", args, true)
}

func cmdJoinApprove(args []string) {
	joinApprovalCommand("joinapprove", args, false)
}

func joinApprovalCommand(name string, args []string, proposal bool) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	key := fs.String("key", "", "this validator's verdict key file (must be in the chain's roster)")
	idx := fs.Int("i", 1, "validator number whose mesh listener to read the pending request from")
	meshHost := fs.String("mesh-host", "127.0.0.1", "address the validator's mesh listener is reached at")
	nodeURL := fs.String("url", "", "read this node URL instead of -i/-mesh-host")
	request := fs.String("request", "", "the request id to approve (from arena joinlist)")
	requestHash := fs.String("request-hash", "", "optional cross-check: the request hash arena joinlist printed")
	relay := fs.String("relay", defaultJoinRelay, "relay to publish the approval to")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	fs.Parse(args)
	target := *nodeURL
	if target == "" {
		target = meshURLFor(*meshHost, *idx)
	}
	if *key == "" || *request == "" {
		joinFatal(name, fmt.Errorf("%w: -key and -request are required", ErrJoinKeyUnreadable))
	}
	err := runJoinApproval(joinApprovalOpts{
		KeyPath: *key, NodeURL: target, RequestID: *request, RequestHash: *requestHash,
		Relay: *relay, At: *at, Proposal: proposal,
	}, os.Stdout, publishJoinEvent, httpPendingFetch)
	if err != nil {
		joinFatal(name, err)
	}
}

func cmdJoinDigest(args []string) {
	fs := flag.NewFlagSet("joindigest", flag.ExitOnError)
	payload := fs.String("payload", "", "the admission payload JSON (no approvals, no anchor)")
	fs.Parse(args)
	if err := runJoinDigest(joinDigestOpts{PayloadPath: *payload}, os.Stdout); err != nil {
		joinFatal("joindigest", err)
	}
}

func cmdJoinSign(args []string) {
	fs := flag.NewFlagSet("joinsign", flag.ExitOnError)
	payload := fs.String("payload", "", "the admission payload JSON (no approvals, no anchor)")
	key := fs.String("key", "", "this validator's verdict key file")
	out := fs.String("out", "", "write the approval JSON here (exchange this file with the submitter)")
	fs.Parse(args)
	if *payload == "" || *key == "" {
		joinFatal("joinsign", fmt.Errorf("%w: -payload and -key are required", ErrJoinPayloadInvalid))
	}
	if err := runJoinSign(joinSignOpts{PayloadPath: *payload, KeyPath: *key, OutPath: *out}, os.Stdout); err != nil {
		joinFatal("joinsign", err)
	}
}

func cmdJoinFact(args []string) {
	fs := flag.NewFlagSet("joinfact", flag.ExitOnError)
	payload := fs.String("payload", "", "the admission payload JSON (the round-2 approvals sign it)")
	key := fs.String("key", "", "the submitting validator's verdict key file")
	anchorHeight := fs.Int64("anchor-height", 0, "parent block height (default: read from -rpc)")
	anchorHash := fs.String("anchor-hash", "", "parent block hash (default: read from -rpc)")
	submit := fs.Bool("submit", false, "broadcast the fact through the validators' loopback RPC")
	node := fs.String("node", "", "check the fact against this node's pending list before signing (BindsFact); e.g. http://127.0.0.1:7101")
	out := fs.String("out", "", "write the signed fact event JSON here")
	at := fs.Int64("at", 0, "unix seconds for the event (default: now)")
	var approvals multiFlag
	fs.Var(&approvals, "approval", "an approval JSON file from arena joinsign (repeatable; may hold one object or an array)")
	var rpcs multiFlag
	fs.Var(&rpcs, "rpc", "a validator CometBFT RPC base, e.g. http://127.0.0.1:26657 (repeatable; fans out on submit)")
	fs.Parse(args)
	if *payload == "" || *key == "" {
		joinFatal("joinfact", fmt.Errorf("%w: -payload and -key are required", ErrJoinPayloadInvalid))
	}
	err := runJoinFact(joinFactOpts{
		KeyPath: *key, PayloadPath: *payload, ApprovalPaths: approvals,
		AnchorHeight: *anchorHeight, AnchorHash: *anchorHash, RPCURLs: rpcs,
		NodeURL: *node, Submit: *submit, OutPath: *out, At: *at,
	}, os.Stdout, nil)
	if err != nil {
		joinFatal("joinfact", err)
	}
}

func joinFatal(name string, err error) {
	fmt.Fprintf(os.Stderr, "arena %s: %v\n", name, err)
	os.Exit(1)
}
