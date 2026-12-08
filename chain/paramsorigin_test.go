package main

// Tests for the content-only kind-1448 mint_origin field: the DIAL-ABLE origin
// a browser client should use for this chain's mint when the committed MintURL
// is a genesis-bound loopback URL a public-origin page cannot reach.
//
// mint_origin is deliberately NOT a Params field: paramsVersion digests Params,
// so advertising an origin must leave every params_version -- and the app hash
// that rides with it -- byte-identical.  These tests pin exactly that, plus the
// publisher's republish-on-origin-change behaviour (the origin is not in the
// digest, so Step must fold it in explicitly or a changed -mint-origin would
// never reach the relay).

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestParamsOriginDoesNotMoveParamsVersion: the same Params built with and
// without an advertised origin carries the SAME non-empty params_version, and
// that version is still the pinned golden digest -- so the field cannot have
// leaked into Params.
func TestParamsOriginDoesNotMoveParamsVersion(t *testing.T) {
	sk := testVerifierKey(t)
	p := genesisParamsNoCohorts()
	if got := paramsVersion(p); got != goldenParamsVersion {
		t.Fatalf("paramsVersion moved: got %s want %s", got, goldenParamsVersion)
	}
	hash := strings.Repeat("cd", 32)

	plain, err := BuildParamsEvent(sk, p, 77, hash, "", tNow)
	if err != nil {
		t.Fatal(err)
	}
	withOrigin, err := BuildParamsEvent(sk, p, 77, hash, "https://mint.example", tNow)
	if err != nil {
		t.Fatal(err)
	}
	var a, b ParamsContent
	if err := json.Unmarshal([]byte(plain.Content), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(withOrigin.Content), &b); err != nil {
		t.Fatal(err)
	}
	if a.ParamsVersion == "" {
		t.Fatal("params_version must not be empty")
	}
	if a.ParamsVersion != b.ParamsVersion {
		t.Fatalf("an advertised mint_origin moved params_version: %q vs %q", a.ParamsVersion, b.ParamsVersion)
	}
	if a.ParamsVersion != goldenParamsVersion {
		t.Fatalf("params_version = %q, want the pinned %q", a.ParamsVersion, goldenParamsVersion)
	}
}

// TestParamsOriginRoundTripsAndIsOmittedWhenEmpty: a set origin is carried and
// read back by ParseParamsEvent; an empty origin leaves NO mint_origin key at
// all (omitempty), so an old chain's event and a new one advertising nothing
// are indistinguishable on the wire.
func TestParamsOriginRoundTripsAndIsOmittedWhenEmpty(t *testing.T) {
	sk := testVerifierKey(t)
	p := genesisParamsNoCohorts()
	hash := strings.Repeat("cd", 32)

	withOrigin, err := BuildParamsEvent(sk, p, 77, hash, "https://mint.example", tNow)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseParamsEvent(withOrigin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.MintOrigin != "https://mint.example" {
		t.Fatalf("mint_origin = %q, want %q", c.MintOrigin, "https://mint.example")
	}

	// Surrounding whitespace is trimmed at the boundary.
	spaced, err := BuildParamsEvent(sk, p, 77, hash, "  https://mint.example  ", tNow)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ParseParamsEvent(spaced, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sc.MintOrigin != "https://mint.example" {
		t.Fatalf("mint_origin = %q, want the trimmed %q", sc.MintOrigin, "https://mint.example")
	}

	plain, err := BuildParamsEvent(sk, p, 77, hash, "", tNow)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.Content, "mint_origin") {
		t.Fatalf("an empty mint_origin must be omitted from the content: %s", plain.Content)
	}
	pc, err := ParseParamsEvent(plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pc.MintOrigin != "" {
		t.Fatalf("absent mint_origin must read back empty, got %q", pc.MintOrigin)
	}
}

// TestPublisherRepublishesWhenMintOriginChanges: the origin is not part of
// Params, so the params digest would not move on its own.  Driving Step twice at
// the SAME committed height with only the origin changed must still publish a
// second kind-1448 carrying the new origin.
func TestPublisherRepublishesWhenMintOriginChanges(t *testing.T) {
	a, _, _ := liveApp(t)
	finalize(t, a, 11, tNow+1) // one commit; the chain is then idle at height 11
	rec := &recordingRelay{}
	now := tNow + 2
	pub, err := NewPublisher(PublisherConfig{
		Key: testVerifierKey(t), Relay: rec, App: a, Every: StateCommitEvery,
		MaxInterval: time.Hour, BlockHash: blockHashOK, Now: func() int64 { return now },
		MintOrigin: "https://a.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	pub.Step(ctx)
	first := eventsOfKind(rec, KindParams)
	if len(first) != 1 {
		t.Fatalf("first pass must publish one params event, got %d: %v", len(first), pub.Records())
	}

	// Same height, same clock, ONLY the advertised origin changes.
	pub.mintOrigin = "https://b.example"
	pub.Step(ctx)
	params := eventsOfKind(rec, KindParams)
	if len(params) != 2 {
		t.Fatalf("a changed mint_origin must republish params at one height, got %d params events: %v", len(params), pub.Records())
	}
	last := params[len(params)-1]
	c, err := ParseParamsEvent(last, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.MintOrigin != "https://b.example" {
		t.Fatalf("republished mint_origin = %q, want %q", c.MintOrigin, "https://b.example")
	}
	if got := tagOf(t, last, "height"); got != "11" {
		t.Fatalf("republished params anchor height = %q, want the unchanged height 11", got)
	}
}
