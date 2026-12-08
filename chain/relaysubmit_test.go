package main

// The RPCSubmitter's cache-hit resolution: CometBFT answers "tx already exists
// in cache" BEFORE CheckTx runs, and its mempool Update() KEEPS a successfully
// committed tx in the cache (only a failing result is removed), so a retry can
// never become an answer.  The submitter asks the same node's /check_tx, which
// calls the app's CheckTx directly and bypasses the cache, for the application's
// verdict: code 0 is success, a non-zero code is terminal with the app's reason,
// and an unreachable /check_tx is transient.
//
// These use an httptest node that speaks the real CometBFT shapes (the cache-hit
// error object and the /check_tx result), so the mapping is pinned to the wire
// rather than to a memory fake.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// cacheHitBody is the RPC error object CometBFT returns for ErrTxInCache.
const cacheHitBody = `{"error":{"message":"tx already exists in cache"}}`

// fakeCheckTxNode is a CometBFT RPC endpoint for the cache-hit path: every
// broadcast_tx_sync answers with the cache-hit error object, and check_tx
// answers with checkTxBody at checkTxStatus (a real result carrying the app's
// code and log, or an RPC error object when the node cannot answer).  It
// returns the server and counters of broadcast and check_tx calls.
func fakeCheckTxNode(t *testing.T, checkTxBody string, checkTxStatus int) (*httptest.Server, *int32, *int32) {
	t.Helper()
	var broadcasts, checks int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "check_tx") {
			atomic.AddInt32(&checks, 1)
			w.WriteHeader(checkTxStatus)
			_, _ = w.Write([]byte(checkTxBody))
			return
		}
		atomic.AddInt32(&broadcasts, 1)
		_, _ = w.Write([]byte(cacheHitBody))
	}))
	t.Cleanup(server.Close)
	return server, &broadcasts, &checks
}

// TestRPCSubmitterCacheHitResolvedByCheckTx pins the mapping: the cache hit is
// not an answer, and /check_tx's application code decides success, terminal or
// transient.
func TestRPCSubmitterCacheHitResolvedByCheckTx(t *testing.T) {
	tx := []byte(`{"id":"cache-hit"}`)

	t.Run("app admits -> success", func(t *testing.T) {
		node, broadcasts, checks := fakeCheckTxNode(t,
			`{"jsonrpc":"2.0","id":-1,"result":{"code":0,"log":"","data":null}}`, http.StatusOK)

		result, err := RPCSubmitter{URLs: []string{node.URL}}.submitOne(context.Background(), node.URL, tx)
		if err != nil {
			t.Fatalf("the app admitting the tx must be success, got %v", err)
		}
		if result.Code != 0 {
			t.Fatalf("code = %d, want 0", result.Code)
		}
		if *broadcasts != 1 || *checks != 1 {
			t.Fatalf("broadcasts=%d checks=%d, want 1 and 1", *broadcasts, *checks)
		}
	})

	t.Run("app rejects -> terminal with the reason", func(t *testing.T) {
		node, _, _ := fakeCheckTxNode(t,
			`{"jsonrpc":"2.0","id":-1,"result":{"code":2,"log":"bid already recorded","data":null}}`, http.StatusOK)

		_, err := RPCSubmitter{URLs: []string{node.URL}}.submitOne(context.Background(), node.URL, tx)
		if err == nil {
			t.Fatal("a non-zero application code must not be success")
		}
		if IsTransientSubmit(err) || IsAppRejection(err) {
			t.Fatalf("err = %v, want a terminal failure carrying the app's reason", err)
		}
		if !strings.Contains(err.Error(), "bid already recorded") {
			t.Fatalf("err = %v, want the application's reason", err)
		}
	})

	t.Run("check_tx unreachable -> transient", func(t *testing.T) {
		node, _, checks := fakeCheckTxNode(t,
			`{"error":{"message":"endpoint is closed while node is catching up"}}`, http.StatusServiceUnavailable)

		_, err := RPCSubmitter{URLs: []string{node.URL}}.submitOne(context.Background(), node.URL, tx)
		if err == nil || !IsTransientSubmit(err) {
			t.Fatalf("err = %v, want transient when check_tx cannot answer", err)
		}
		if *checks != 1 {
			t.Fatalf("check_tx calls = %d, want 1", *checks)
		}
	})
}

// TestObserverCacheHitResolvesThroughCheckTx is the end-to-end proof that a
// cache hit settles: a real signed event goes through a real RPCSubmitter
// against the fake node, /check_tx's app code decides the outcome, and the
// durable cursor advances instead of freezing (the livelock a plain retry
// caused).
func TestObserverCacheHitResolvesThroughCheckTx(t *testing.T) {
	cases := map[string]struct {
		checkTxBody   string
		wantCommitted int
		wantDropped   int
	}{
		"app admits":  {`{"result":{"code":0,"log":""}}`, 1, 0},
		"app rejects": {`{"result":{"code":2,"log":"bid already recorded"}}`, 0, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			event := signedCreate(t, nostr.GeneratePrivateKey(), "Cache hit resolved", 1_800_000_160)
			node, _, checks := fakeCheckTxNode(t, tc.checkTxBody, http.StatusOK)

			cursor := newFakeCursor()
			observer, err := NewObserver(ObserverConfig{
				URL: "ws://cache.example", Submitter: RPCSubmitter{URLs: []string{node.URL}},
				Cursor: cursor, Logger: quietLogger(),
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			observer.HandleForTest(ctx, &event)

			since, id := cursor.since("ws://cache.example")
			if since.Unix() != int64(event.CreatedAt) || id != event.ID {
				t.Fatalf("cursor = (%s, %s), want (%s, %s): a resolved cache hit must settle",
					since, id, time.Unix(int64(event.CreatedAt), 0).UTC(), event.ID)
			}
			if committed, _, _, _ := observer.Stats(); int(committed) != tc.wantCommitted {
				t.Fatalf("committed = %d, want %d", committed, tc.wantCommitted)
			}
			if dropped := observer.Dropped(); int(dropped) != tc.wantDropped {
				t.Fatalf("dropped = %d, want %d", dropped, tc.wantDropped)
			}
			if *checks != 1 {
				t.Fatalf("check_tx calls = %d, want 1", *checks)
			}
		})
	}
}

// TestObserverCacheHitCheckTxUnreachableRetries: when /check_tx cannot answer,
// the cache hit is transient, so the event stays unsettled -- the cursor holds,
// nothing is committed or dropped -- and the worker retries until the node can
// answer.
func TestObserverCacheHitCheckTxUnreachableRetries(t *testing.T) {
	event := signedCreate(t, nostr.GeneratePrivateKey(), "Cache hit retry", 1_800_000_170)
	node, _, checks := fakeCheckTxNode(t,
		`{"error":{"message":"endpoint is closed while node is catching up"}}`, http.StatusServiceUnavailable)

	cursor := newFakeCursor()
	observer, err := NewObserver(ObserverConfig{
		URL: "ws://cache.example", Submitter: RPCSubmitter{URLs: []string{node.URL}},
		Cursor: cursor, Logger: quietLogger(), RetryBackoff: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	observer.RunRetriesForTest(ctx)

	observer.HandleForTest(ctx, &event)

	waitFor(t, 5*time.Second, func() bool { return atomic.LoadInt32(checks) >= 2 },
		"the transient cache-hit resolution to be retried")
	if since, _ := cursor.since("ws://cache.example"); !since.IsZero() {
		t.Fatalf("cursor advanced to %s while check_tx could not answer", since)
	}
	if committed, _, _, _ := observer.Stats(); committed != 0 {
		t.Fatalf("committed = %d, want 0 before the node answers", committed)
	}
	if dropped := observer.Dropped(); dropped != 0 {
		t.Fatalf("dropped = %d, want 0 before the node answers", dropped)
	}
}

// TestSubmitEventSingleEndpointAcceptsWithoutStalling: the node's submitter has
// exactly one endpoint (its own RPC), and an acceptance there returns promptly
// instead of paying a per-endpoint timeout.  The elapsed bound is generous
// (far under the 20 s default) so it is a stall guard, not a stopwatch.
func TestSubmitEventSingleEndpointAcceptsWithoutStalling(t *testing.T) {
	accept, hits := fakeRPCServer(t, `{"result":{"code":0,"log":"","hash":"CAFE"}}`)
	event := signedCreate(t, nostr.GeneratePrivateKey(), "Single endpoint", 1_800_000_900)
	wire := toChainEvent(&event)

	start := time.Now()
	result, err := RPCSubmitter{URLs: []string{accept.URL}, Timeout: 20 * time.Second}.SubmitEvent(context.Background(), wire)
	if err != nil {
		t.Fatalf("single-endpoint submit: %v", err)
	}
	if result.TxHash != "CAFE" {
		t.Fatalf("hash = %q, want CAFE", result.TxHash)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("single-endpoint submit took %s, want far under the %s timeout", elapsed, 20*time.Second)
	}
	if got := atomic.LoadInt32(hits); got != 1 {
		t.Fatalf("local endpoint hits = %d, want 1", got)
	}
}
