package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// relayURLs is a repeatable string flag: `-relay ws://a -relay ws://b`.  It is
// a list, not a single URL, because a validator should be able to follow several
// relays; the deployment today configures one, tests configure one, but nothing
// assumes it.
type relayURLs []string

func (urls *relayURLs) String() string { return strings.Join(*urls, ",") }

func (urls *relayURLs) Set(value string) error {
	for _, u := range *urls {
		if u == value {
			return nil
		}
	}
	*urls = append(*urls, value)
	return nil
}

// startRelayIngest starts one observer per configured relay URL.  rpcURLs is
// the node's OWN CometBFT RPC endpoint (localRPCEndpoint), one element: a tx
// submitted there is gossiped to the p2p peers by CometBFT's mempool reactor,
// so it reaches the current proposer's own mempool without any node opening its
// RPC to a peer (see RPCSubmitter for the classification and localRPCEndpoint
// for why one local endpoint suffices).  The durable cursor at cursorPath is
// loaded once and shared by every observer, and each observer resumes from the
// position its relay was left at.  The returned stop function cancels every
// observer and waits for them to exit.
//
// storeCursorPath is a SEPARATE durable cursor, advanced only by the store
// kinds (join and pairing traffic). It is not cursorPath: sharing the auction
// cursor silently loses a stored event that arrived before unrelated
// create/bid traffic committed (the Item 5 audit finding, relayobserve.go:514).
// An empty path disables store-cursor persistence, and the subscription then
// falls back to the store's retention window.
//
// The observers are returned as well as stopped: each one retains the join and
// pairing layers' relay events (StoreKinds) and never submits them, so the
// node's pending-join and pending-pair views are built from what they hold.
// Nothing else holds those payloads -- the observer used to keep only ids.
func startRelayIngest(ctx context.Context, urls []string, rpcURLs []string, cursorPath, storeCursorPath string, logger *log.Logger) (func(), []*Observer, error) {
	if len(urls) == 0 {
		return func() {}, nil, nil
	}
	if logger == nil {
		logger = log.Default()
	}
	cursor, err := loadRelayCursor(cursorPath)
	if err != nil {
		return nil, nil, err
	}
	storeCursor, err := loadRelayCursor(storeCursorPath)
	if err != nil {
		return nil, nil, err
	}
	ingestContext, cancel := context.WithCancel(ctx)
	var stops []func()
	observers := make([]*Observer, 0, len(urls))
	for _, url := range urls {
		submitter := RPCSubmitter{URLs: rpcURLs, Timeout: 20 * time.Second}
		config := ObserverConfig{URL: url, Submitter: submitter, Cursor: cursor, Logger: logger}
		if storeCursorPath != "" {
			config.StoreCursor = storeCursor
		}
		if since, eventID := cursor.since(url); !since.IsZero() {
			config.Since = &since
			config.ResumeEventID = eventID
		}
		observer, err := NewObserver(config)
		if err != nil {
			cancel()
			for _, stop := range stops {
				stop()
			}
			return nil, nil, err
		}
		observers = append(observers, observer)
		done := make(chan struct{})
		go func() {
			defer close(done)
			if err := observer.Run(ingestContext); err != nil && !errors.Is(err, context.Canceled) {
				logger.Printf("relay observer (%s) stopped: %v", url, err)
			}
		}()
		stops = append(stops, func() { <-done })
		logger.Printf("relay ingest: %s -> %v", url, rpcURLs)
	}
	return func() {
		cancel()
		for _, stop := range stops {
			stop()
		}
	}, observers, nil
}

// relayObserverView publishes the running observers to the mesh listener's
// handler.  The ingest is started AFTER the listener is built (it needs the RPC
// URLs), so the handler that reads this must not race with the assignment --
// the mutex is that guarantee, not an optimisation.
type relayObserverView struct {
	mu        sync.RWMutex
	observers []*Observer
}

func (v *relayObserverView) set(observers []*Observer) {
	v.mu.Lock()
	v.observers = observers
	v.mu.Unlock()
}

// stored returns every retained join-layer event from every observer, in one
// deterministic order.
func (v *relayObserverView) stored() []Event {
	v.mu.RLock()
	observers := append([]*Observer(nil), v.observers...)
	v.mu.RUnlock()
	out := make([]Event, 0, len(observers))
	for _, observer := range observers {
		out = append(out, observer.StoredEvents()...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// pending is the operator's pending-join view over every observer's retained
// records. It uses the records the observer parsed when it retained them
// (StoredJoins), so a GET performs no signature verification: the crypto
// happened once per event, in retain, not once per request per GET.
func (v *relayObserverView) pending(p Params) []PendingJoin {
	v.mu.RLock()
	observers := append([]*Observer(nil), v.observers...)
	v.mu.RUnlock()
	out := make([]StoredJoin, 0, len(observers))
	for _, observer := range observers {
		out = append(out, observer.StoredJoins()...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Event.CreatedAt != out[j].Event.CreatedAt {
			return out[i].Event.CreatedAt < out[j].Event.CreatedAt
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return PendingJoinsStored(out, p)
}

// storedPairs returns every retained pairing event from every observer in one
// deterministic order. It is separate from stored(): the join view must not
// count a pairing event, and the pairing view must not count a join event.
func (v *relayObserverView) storedPairs() []StoredPair {
	v.mu.RLock()
	observers := append([]*Observer(nil), v.observers...)
	v.mu.RUnlock()
	out := make([]StoredPair, 0, len(observers))
	for _, observer := range observers {
		out = append(out, observer.StoredPairs()...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Event.CreatedAt != out[j].Event.CreatedAt {
			return out[i].Event.CreatedAt < out[j].Event.CreatedAt
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return out
}

// pendingPairs is the operator's pending-pairs view over every observer's
// retained records. It uses the parsed records the observer made in retain, so
// a GET performs no signature verification -- the crypto happened once per
// event, not once per request per GET.
func (v *relayObserverView) pendingPairs() []PendingPair {
	return PendingPairsStored(v.storedPairs())
}

// relayPublisher is how a client's event reaches the relay (the transport) when
// the gateway is configured with one.  The gateway keeps its direct-submit path
// as a fallback for a client that has no relay.
type relayPublisher struct {
	urls   []string
	client *http.Client
}

func newRelayPublisher(urls []string) *relayPublisher {
	if len(urls) == 0 {
		return nil
	}
	return &relayPublisher{urls: urls, client: &http.Client{Timeout: 10 * time.Second}}
}

// Publish sends an already signed Nostr event to every configured relay.  It
// returns nil if at least one relay accepted it, and the last error otherwise.
// The caller (gateway /api/tx) then falls back to the direct validator submit
// when there is no relay at all.
func (publisher *relayPublisher) Publish(ctx context.Context, event Event) error {
	if publisher == nil || len(publisher.urls) == 0 {
		return errors.New("no relay configured")
	}
	var lastErr error
	for _, url := range publisher.urls {
		relay, err := nostr.RelayConnect(ctx, url)
		if err != nil {
			lastErr = err
			continue
		}
		converted, err := toNostrEvent(event)
		if err != nil {
			relay.Close()
			lastErr = err
			continue
		}
		if err := relay.Publish(ctx, *converted); err != nil {
			relay.Close()
			lastErr = err
			continue
		}
		relay.Close()
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("no relay accepted the event")
	}
	return lastErr
}

// toNostrEvent is the inverse of toChainEvent, used by the publisher.
func toNostrEvent(event Event) (*nostr.Event, error) {
	converted := &nostr.Event{
		ID:        event.ID,
		PubKey:    event.Pubkey,
		CreatedAt: nostr.Timestamp(event.CreatedAt),
		Kind:      event.Kind,
		Content:   event.Content,
		Sig:       event.Sig,
	}
	converted.Tags = make(nostr.Tags, len(event.Tags))
	for index, tag := range event.Tags {
		converted.Tags[index] = nostr.Tag(append([]string(nil), tag...))
	}
	return converted, nil
}
