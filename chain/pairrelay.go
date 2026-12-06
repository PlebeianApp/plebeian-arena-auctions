package main

// STAGE E — reading the pairing view from the RELAY, not from a node.
//
// WHY THIS FILE EXISTS. Stage A's commands read the pending view from a running
// node's /pairs. That works when a chain already exists (a joiner's node is
// running), but it cannot work for the FIRST pair: there is no genesis yet, so
// there is no node to serve /pairs, so neither command can see the other. The
// design note's step 1 is "A monitors the relay" -- this is that monitor.
//
// It builds the SAME view (PendingPairs) from the events the relay retains, so
// the command and the node cannot disagree about what an announce is.

import (
	"context"
	"fmt"
	"time"
)

// pairRelayQuiet is how long the reader waits for one more event before it
// considers the relay's retained set complete. A relay sends EOSE, but the
// client exposes a stream, not the marker, so a quiet period is the bound.
const pairRelayQuiet = 400 * time.Millisecond

// pairRelayWindow bounds the whole read, so a chatty relay cannot hold an
// operator command open.
const pairRelayWindow = 5 * time.Second

// relayPendingPairs binds the relay-based reader to one relay, so a command can
// pass it where a pairPendingFetch is expected.
func relayPendingPairs(relayURL string) pairPendingFetch {
	return func(ctx context.Context, _ string) ([]PendingPair, error) {
		return fetchPendingPairsFromRelay(ctx, relayURL, pairRelayQuiet, pairRelayWindow)
	}
}

// fetchPendingPairsFromRelay reads the pairing kinds the relay holds and builds
// the pending view. It is a drop-in pairPendingFetch whose second argument is
// ignored (the relay is already captured), so the command paths do not need a
// second fetch type.
func fetchPendingPairsFromRelay(ctx context.Context, relayURL string, quiet, window time.Duration) ([]PendingPair, error) {
	if quiet <= 0 {
		quiet = pairRelayQuiet
	}
	if window <= 0 {
		window = pairRelayWindow
	}
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	c, err := DialRelay(ctx, relayURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPairPendingUnavailable, relayURL, err)
	}
	defer c.Close()
	stream, closeSub, err := c.Subscribe(ctx, RelayFilter{Kinds: PairKinds})
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrPairPendingUnavailable, relayURL, err)
	}
	defer closeSub()

	var events []Event
	idle := time.NewTimer(quiet)
	defer idle.Stop()
	for {
		select {
		case ev, ok := <-stream:
			if !ok {
				return PendingPairs(events), nil
			}
			if ev != nil {
				events = append(events, *ev)
			}
			if !idle.Stop() {
				select {
				case <-idle.C:
				default:
				}
			}
			idle.Reset(quiet)
		case <-idle.C:
			return PendingPairs(events), nil
		case <-ctx.Done():
			return PendingPairs(events), nil
		}
	}
}
