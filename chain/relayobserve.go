package main

// Relay ingest: instead of (only) accepting a signed Nostr event over HTTP at
// the gateway, every validator subscribes to the configured relay(s) and
// submits the events it sees there into its own node's mempool.  The relay is
// transport and discovery; the chain stays the durable record.
//
// This is a port of the observer half of the sibling `internal/relay` package
// onto this module.  It keeps the behaviour that mattered there:
//
//   - the event's Schnorr signature is verified BEFORE anything else, so a
//     hostile or malformed event is dropped rather than crashing the observer;
//   - events are de-duplicated by id, so a republish (or a replay) commits once;
//   - a reconnect re-subscribes from the last created_at actually seen, so a
//     dropped connection loses nothing the relay still holds;
//   - a transient submit refusal is retried with backoff in its own goroutine,
//     so the receive loop keeps draining the socket and the event is not lost
//     when the node is still catching up;
//   - a durable per-relay cursor (relaycursor.go) lets a restart resume from the
//     last event processed instead of re-reading the whole relay;
//   - the last transport error and the live-subscription flag are exposed for
//     readiness probes and tests.
//
// The relay itself is not implemented here.  It is an external process (for
// tests, `nak serve`; in production, any NIP-01 relay) and it never timestamps,
// never orders, and never decides validity beyond a signature check.  Every
// time rule keeps running on committed block time.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// RelayKinds are the kinds the ingest transports: auction create and bid.  The
// chain does not ingest a settlement carrier (kind 1452); an executor performs
// the swap and carries the committee signature, not a chain fact.
var RelayKinds = []int{KindCreate, KindBid}

// IsRelayKind reports whether kind is one this ingest transports.
func IsRelayKind(kind int) bool {
	for _, k := range RelayKinds {
		if kind == k {
			return true
		}
	}
	return false
}

// ObserverConfig configures one observer.
type ObserverConfig struct {
	// URL is the relay websocket, e.g. ws://127.0.0.1:10547.
	URL string
	// Submitter delivers each observed event to the chain.
	Submitter Submitter
	// Kinds overrides the subscribed kinds; defaults to RelayKinds.
	Kinds []int
	// ProbeKinds are kinds subscribed for liveness only: they are never
	// submitted, never enter the id de-dupe set, and never advance the durable
	// cursor.  A kind that is also in Kinds is not a probe kind.  nil defaults
	// to []int{KindStateCommit}: every validator publishes a state commitment
	// (1447) about every 10 s, so receiving one is a real round trip over the
	// relay and needs no protocol change.
	//
	// The outage this closes (2026-11-24..27): an observer's TCP socket went
	// half-open and delivered nothing more.  go-nostr surfaces no error for
	// that, so the receive loop blocked on subscription.Events forever, Run's
	// reconnect loop never ran, and a kind-1440 create published 2026-11-27 was
	// silently never submitted -- no log line, the cursor frozen -- until a
	// manual restart replayed it.  A kind the relay already carries every 10 s
	// is the cheapest possible proof the socket is still moving bytes.
	ProbeKinds []int
	// StoreKinds are kinds subscribed and RETAINED but NEVER submitted: the
	// third category beside the submitted kinds and the liveness probes. The
	// observer keeps their payloads (StoredEvents/StoredJoins/StoredPairs) so
	// the node has a view of them, and no code path hands one to the submitter
	// -- a store kind is not an auction fact and must not become a chain
	// transaction. nil defaults to JoinKinds followed by PairKinds: the join
	// request (1455) / approval (1456) and the pairing announce (1457) /
	// request (1458) / accept (1459) are relay events under the off-chain model
	// (spec §1 ITEM 5; BUILD-BRIEF-pairing-flow.md STAGE A), and the production
	// observer is built with URL/Submitter/Cursor/Logger only (relayingest.go),
	// so a default is the only thing that can subscribe them.
	// A kind that is also in Kinds is not a store kind.
	//
	// THEIR OWN ANCHOR, NOT THE AUCTION CURSOR. A store kind is retained with
	// its payload and IS signature-verified (the node acts on what it retains).
	// It never enters seenIDs and never advances the durable auction cursor. It
	// is also NOT subscribed from that cursor: the cursor advances on unrelated
	// create/bid traffic, so asking from it would skip a request retained
	// before that traffic committed -- the request would be lost on restart and
	// its later approvals would become orphans. The store kinds are anchored to
	// StoreCursor, their OWN durable cursor, and never earlier than the store's
	// own retention window (storeTTL below): at any instant the store can only
	// hold events created within storeTTL, so a cursor older than the window is
	// clamped to it and cannot ask for events retention would discard anyway.
	// Retention itself is bounded by storeTTL and storeMaxEvents.
	StoreKinds []int
	// StoreCursor records how far the STORE kinds have been processed, durably,
	// and is advanced ONLY by retained store-kind events. It is a separate file
	// and a separate type from Cursor on purpose: the Item 5 audit found the
	// auction cursor shared with create/bid traffic, and a shared cursor
	// silently loses a stored request that arrived before that traffic
	// committed. Nil disables store-cursor persistence; the subscription then
	// falls back to the retention window.
	StoreCursor CursorResumer
	// IdleTimeout is how long a session may receive no frame at all before it
	// is torn down and resubscribed.  It is what turns the half-open socket
	// above into a visible reconnect: a dead subscription stops carrying the
	// 10 s probe, the deadline fires, Run logs `session ended: …` and dials
	// again, and the durable cursor makes the replay lossless.  Any frame --
	// a real event or a probe -- resets it, so a healthy relay never trips it.
	// Zero takes defaultIdleTimeout; a negative value disables the deadline,
	// which tests use to run session() without a real clock.
	IdleTimeout time.Duration
	// Since is the earliest created_at to request on the first subscribe.  It
	// advances as events are seen so a reconnect only re-fetches the window it
	// might have missed.  Zero means "from the beginning of the relay".
	Since *time.Time
	// ResumeEventID is the id that goes with Since in the startup log, so an
	// operator can see exactly which event a restart resumed after.  It is
	// empty when Since is unknown.
	ResumeEventID string
	// Cursor records how far this relay has been processed, durably.  When set,
	// it is advanced on a success or a terminal rejection, and never on a
	// transient failure.  Nil disables cursor persistence.
	Cursor CursorRecorder
	// ReconnectDelay is how long to wait before retrying a dropped connection.
	ReconnectDelay time.Duration
	// RetryBackoff is the first delay before retrying a refused submit; it
	// doubles up to retryBackoffMax.  Zero means retryBackoff.  Tests set it
	// small so a path that needs many retries does not cost wall-clock seconds.
	RetryBackoff time.Duration
	// OnSubmit, when set, is called after a successful submission.  It must not
	// block.
	OnSubmit func(event Event, result SubmitResult)
	// Logger receives progress; nil means log.Default.
	Logger *log.Logger
}

// Observer reads auction events from a relay and submits them to the chain.  One
// observer per validator is the intended deployment.  The chain's own state
// guard (a create for an existing auction, a bid already recorded) makes a
// replay a no-op, so running more than one observer is safe too.
type Observer struct {
	config ObserverConfig

	// connect opens one subscription: connectAndSubscribe in production, a
	// scripted fake in tests.  It is a seam so the idle deadline and the
	// resubscribe it causes can be exercised without a socket.
	connect func(ctx context.Context, url string, filters nostr.Filters) (*relaySubscription, error)

	mu         sync.Mutex
	lastSeen   time.Time
	lastFrame  time.Time
	seenIDs    map[string]struct{}
	submitted  int
	dropped    int
	lastError  error
	subscribed bool

	// stored holds the payloads of the store kinds (StoreKinds): retained,
	// verified and parsed once, and never submitted. It is this node's own view
	// of the join layer, and the pending list (PendingJoins) is built from it.
	// It is in-memory by design; a restart re-reads the STORE'S OWN retention
	// window from the relay (storeTTL), never the auction cursor.
	stored map[string]StoredJoin
	// storedPairs holds the pairing kinds' (1457/1458/1459) payloads for the
	// same reason, in a map of its own: the join view must not have to know
	// about pairing kinds, and PendingPairsStored must not be able to count a
	// join event. Bounded by the same storeTTL and storeMaxEvents.
	storedPairs map[string]StoredPair

	// queue holds events whose submit failed transiently, in arrival order; the
	// retry worker drains it with exponential backoff.  workerOnce keeps exactly
	// one worker per observer, however many times Run is entered.
	queue        *retryQueue
	workerOnce   sync.Once
	workerActive bool

	// pending is how many events are queued or in flight (unsettled); while it
	// is non-zero the durable cursor must not move, or a restart would resume
	// past an event that never reached the chain.  settled is the highest
	// position seen settled while pending was non-zero, flushed once it drains.
	pending    int
	settled    cursorEntry
	settledSet bool
}

// NewObserver validates configuration and returns an observer ready to Run.
func NewObserver(config ObserverConfig) (*Observer, error) {
	if config.URL == "" {
		return nil, errors.New("observer requires a relay URL")
	}
	if config.Submitter == nil {
		return nil, errors.New("observer requires a submitter")
	}
	if len(config.Kinds) == 0 {
		config.Kinds = append([]int(nil), RelayKinds...)
	}
	if config.ProbeKinds == nil {
		config.ProbeKinds = []int{KindStateCommit}
	}
	if config.StoreKinds == nil {
		config.StoreKinds = append(append([]int(nil), JoinKinds...), PairKinds...)
	}
	// A kind in BOTH lists is silently never retained: handle() asks probeKind
	// first, so the event returns as a liveness frame and the store never sees
	// it. That is a configuration defect with no visible symptom, so it is
	// refused by name at construction.
	for _, probe := range config.ProbeKinds {
		for _, stored := range config.StoreKinds {
			if probe == stored {
				return nil, fmt.Errorf("%w: kind %d is in both ProbeKinds and StoreKinds; handle() would treat it as a probe and never retain it", ErrObserverKindOverlap, probe)
			}
		}
	}
	if config.IdleTimeout == 0 {
		config.IdleTimeout = defaultIdleTimeout
	}
	if config.ReconnectDelay <= 0 {
		config.ReconnectDelay = time.Second
	}
	if config.RetryBackoff <= 0 {
		config.RetryBackoff = retryBackoff
	}
	if config.Logger == nil {
		config.Logger = log.Default()
	}
	observer := &Observer{config: config, seenIDs: map[string]struct{}{}, stored: map[string]StoredJoin{}, storedPairs: map[string]StoredPair{}, queue: newRetryQueue(), connect: connectAndSubscribe}
	if config.Since != nil {
		observer.lastSeen = *config.Since
	}
	return observer, nil
}

// retryBackoff is the first retry delay; it doubles up to retryBackoffMax.  A
// refused submit is usually "the node is not ready yet", which clears in well
// under a second, so the first attempt comes back quickly and only a node that
// stays down waits the cap.
const (
	retryBackoff    = 250 * time.Millisecond
	retryBackoffMax = 5 * time.Second
)

// ErrObserverKindOverlap: a kind is named in both ProbeKinds and StoreKinds.
// handle() asks probeKind first, so the event would be counted as a liveness
// frame and never retained -- a silent hole in the operator's pending view.
var ErrObserverKindOverlap = errors.New("observer_kind_overlap")

const (
	// storeTTL bounds how long a stored (join-layer) event is retained, and is
	// ALSO the store subscription's anchor: at any instant the store can only
	// hold events created within storeTTL, so asking the relay for the same
	// window covers every retained request.
	//
	// 24 h because a join round is an operator ceremony -- the approval, then
	// an ACL loop over every validator, then the DKG -- measured in minutes to
	// a few hours. A day covers an overnight window with margin; a request
	// older than that is not actionable (the fact is anchored to the parent
	// block, so an admission that waited a day needs a fresh request anyway).
	// The cost it bounds is real: every retained event is permanent heap on
	// every validator, and requests are public by design.
	storeTTL = 24 * time.Hour
	// storeMaxEvents bounds how many stored events one relay observer holds.
	// 256 covers a handful of concurrent joiners times the roster: 8 requests
	// with 32 approvals each, or 32 requests with 8. It also bounds the work a
	// GET can cause: with the parsed cache in retain, a view over 256 records
	// does no signature verification at all. The oldest by (created_at, id) is
	// evicted first, deterministically.
	storeMaxEvents = 256
)

// defaultIdleTimeout is how long a subscription may receive no frame at all
// before it is presumed dead: a half-open socket delivers neither data nor an
// error, so the only signal that it is gone is the silence itself.  It sits well
// above the ~10 s state-commit cadence, so a healthy relay never trips it, and
// well below the multi-day silent window the 2026-11 outage ran for.
const defaultIdleTimeout = 45 * time.Second

// probeSlack widens the probe's since window past the idle deadline, so a
// subscription that is merely between heartbeats is not mistaken for a dead one
// at the window's edge.
const probeSlack = 15 * time.Second

// probeWindow is how far back a liveness-probe subscription asks: the idle
// deadline plus probeSlack.  A disabled deadline falls back to the default, so a
// probe is never asked to replay the whole relay.
func probeWindow(idle time.Duration) time.Duration {
	if idle <= 0 {
		idle = defaultIdleTimeout
	}
	return idle + probeSlack
}

// storeWindowStart is the instant the store kinds' subscription asks from: the
// store's OWN retention horizon. It is a pure function of the clock and
// storeTTL, not of any event the observer has seen, which is what makes it
// impossible for unrelated auction traffic to advance it past a retained
// request (the defect the audit found in the shared cursor).
func storeWindowStart(now time.Time) time.Time { return now.Add(-storeTTL) }

// storeAnchor is the instant a store kind's subscription asks from: the store's
// OWN durable cursor when it is inside the retention window, and the window
// otherwise. It never consults config.Cursor (the auction cursor): that cursor
// advances on create/bid traffic and would skip a stored event this node
// retained before that traffic committed -- the Item 5 audit finding.
//
// The window is the FLOOR as well as the retention bound: a cursor older than
// it asks for events retention would discard on arrival, so it is clamped.
func (observer *Observer) storeAnchor(now time.Time) time.Time {
	window := storeWindowStart(now)
	if observer.config.StoreCursor == nil {
		return window
	}
	since, _ := observer.config.StoreCursor.since(observer.config.URL)
	if since.IsZero() || since.Before(window) {
		return window
	}
	return since
}

// kindIn reports whether kind is in kinds. It is a local helper rather than a
// map because the lists are at most a handful of entries.
func kindIn(kinds []int, kind int) bool {
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// maxAppRetries bounds how many times an application rejection is submitted
// before the event is dropped, counting the receive loop's first attempt.  The
// refusal is deterministic for the committed state the node had when it
// answered, and that state moves: a bid or supersession published before its
// create's block commits is rejected with "unknown auction" or "update must
// reference the auction root" and succeeds one block later.  The default
// backoff sequence (250 ms, 500 ms, 1 s, 2 s) covers ~3.75 s, comfortably more
// than one block, so the race resolves; an event the chain keeps rejecting is
// dropped after that instead of being retried forever.
const maxAppRetries = 5

// retryItem is one queued event and how many submit attempts it has cost.
type retryItem struct {
	event    Event
	attempts int
}

// retryQueue is an unbounded, arrival-ordered FIFO of events awaiting retry,
// de-duplicated by id so a relay replay cannot queue a second copy.  next blocks
// until an item is queued or ctx is done; it is not a channel so the receive
// loop never blocks on a full buffer.
type retryQueue struct {
	mu    sync.Mutex
	items []retryItem
	ids   map[string]struct{}
	wake  chan struct{}
}

func newRetryQueue() *retryQueue {
	return &retryQueue{ids: map[string]struct{}{}, wake: make(chan struct{}, 1)}
}

// push appends the event unless its id is already queued, then wakes the worker.
// The item starts at one attempt because the receive loop has already made the
// first one.
func (queue *retryQueue) push(event Event) {
	queue.mu.Lock()
	if _, queued := queue.ids[event.ID]; queued {
		queue.mu.Unlock()
		return
	}
	queue.ids[event.ID] = struct{}{}
	queue.items = append(queue.items, retryItem{event: event, attempts: 1})
	queue.mu.Unlock()
	queue.signal()
}

// pushFront puts an event a worker took but could not finish back at the head,
// preserving arrival order and its attempt count across a cancelled worker.
func (queue *retryQueue) pushFront(item retryItem) {
	queue.mu.Lock()
	if _, queued := queue.ids[item.event.ID]; !queued {
		queue.ids[item.event.ID] = struct{}{}
		queue.items = append([]retryItem{item}, queue.items...)
	}
	queue.mu.Unlock()
	queue.signal()
}

// next blocks until an event is queued or ctx is done.
func (queue *retryQueue) next(ctx context.Context) (retryItem, bool) {
	for {
		queue.mu.Lock()
		if len(queue.items) > 0 {
			item := queue.items[0]
			queue.items = queue.items[1:]
			queue.mu.Unlock()
			return item, true
		}
		queue.mu.Unlock()
		select {
		case <-ctx.Done():
			return retryItem{}, false
		case <-queue.wake:
		}
	}
}

// done forgets the queued id once the event is finished (committed or dropped).
func (queue *retryQueue) done(id string) {
	queue.mu.Lock()
	delete(queue.ids, id)
	queue.mu.Unlock()
}

// drain returns and clears everything still queued.
func (queue *retryQueue) drain() []Event {
	queue.mu.Lock()
	items := queue.items
	queue.items = nil
	queue.ids = map[string]struct{}{}
	queue.mu.Unlock()
	events := make([]Event, 0, len(items))
	for _, item := range items {
		events = append(events, item.event)
	}
	return events
}

func (queue *retryQueue) signal() {
	select {
	case queue.wake <- struct{}{}:
	default:
	}
}

// startWorker starts the retry worker exactly once.  Run calls it for the whole
// Run; RunRetriesForTest calls it so a test can retry without a socket.
func (observer *Observer) startWorker(ctx context.Context) {
	observer.workerOnce.Do(func() {
		observer.mu.Lock()
		observer.workerActive = true
		observer.mu.Unlock()
		go observer.retryWorker(ctx)
	})
}

// RunRetriesForTest starts the transient-retry worker without opening a relay
// socket, so a test can pair it with HandleForTest and exercise retry in
// isolation.  Production code reaches the same worker through Run.
func (observer *Observer) RunRetriesForTest(ctx context.Context) {
	observer.startWorker(ctx)
}

// retryWorker drains the retry queue, retrying each event with exponential
// backoff until it commits, is terminally rejected, or ctx is done.  It runs in
// its own goroutine so the receive loop keeps draining the socket while a retry
// is pending.  Anything still queued when it exits is handed back to the next
// session's replay: its id is forgotten so the re-subscription is not skipped.
func (observer *Observer) retryWorker(ctx context.Context) {
	defer func() {
		observer.forget(observer.queue.drain())
		observer.mu.Lock()
		observer.workerActive = false
		// Nothing is queued or in flight any more, and the drained events were
		// forgotten so the next session's replay re-reads them: the cursor
		// stays behind them rather than being flushed past them.
		observer.pending = 0
		observer.settledSet = false
		observer.mu.Unlock()
	}()
	for {
		item, ok := observer.queue.next(ctx)
		if !ok {
			return
		}
		backoff := observer.config.RetryBackoff
		for {
			// The initial attempt already happened in handle; every retry here
			// waits first, starting at RetryBackoff and doubling to the 5 s cap.
			select {
			case <-ctx.Done():
				observer.queue.pushFront(item)
				return
			case <-time.After(backoff):
			}
			item.attempts++
			result, err := observer.config.Submitter.SubmitEvent(ctx, item.event)
			if err == nil {
				observer.queue.done(item.event.ID)
				observer.committed(item.event, result, true)
				break
			}
			appRejection := IsAppRejection(err)
			if !IsTransientSubmit(err) && !appRejection {
				observer.queue.done(item.event.ID)
				observer.droppedEvent(item.event, err, true)
				break
			}
			if appRejection && item.attempts >= maxAppRetries {
				// The application has answered this many times; the state that
				// would change its mind has not moved, so stop.
				observer.queue.done(item.event.ID)
				observer.config.Logger.Printf("relay observer: dropping %s after %d attempts: %v", item.event.ID, item.attempts, err)
				observer.droppedEvent(item.event, err, true)
				break
			}
			observer.recordError(fmt.Errorf("submit %s: %w", item.event.ID, err))
			if backoff *= 2; backoff > retryBackoffMax {
				backoff = retryBackoffMax
			}
			observer.config.Logger.Printf("relay observer: retrying %s in %s: %v", item.event.ID, backoff, err)
		}
	}
}

// forget removes ids from the in-memory dedupe set, so a later session's replay
// re-handles an event the retry worker could not finish.
func (observer *Observer) forget(events []Event) {
	if len(events) == 0 {
		return
	}
	observer.mu.Lock()
	for _, event := range events {
		delete(observer.seenIDs, event.ID)
	}
	observer.mu.Unlock()
}

// Run observes until ctx is cancelled, reconnecting on transport failure.
func (observer *Observer) Run(ctx context.Context) error {
	observer.startWorker(ctx)
	if since, id := observer.resumePoint(); !since.IsZero() {
		observer.config.Logger.Printf("relay observer: resuming from cursor %s (%s)", since.UTC().Format(time.RFC3339), id)
	}
	for {
		if err := observer.session(ctx); err != nil && !errors.Is(err, context.Canceled) {
			observer.recordError(err)
			observer.config.Logger.Printf("relay observer: session ended: %v (retrying in %s)", err, observer.config.ReconnectDelay)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(observer.config.ReconnectDelay):
		}
	}
}

// resumePoint is the cursor value the observer starts from, if any: the
// configured Since (seeded from the durable cursor) and the event id that goes
// with it.
func (observer *Observer) resumePoint() (time.Time, string) {
	if observer.config.Since == nil {
		return time.Time{}, ""
	}
	return *observer.config.Since, observer.config.ResumeEventID
}

// session runs one connection.  Every fresh subscription asks for events since
// the last one it actually processed, so anything published while disconnected
// is delivered by the replay rather than lost.
//
// A session also arms an IdleTimeout: if not one frame arrives within it -- real
// or probe -- the socket is presumed dead and the session returns an error.  Run
// logs `session ended: …`, waits, and calls session again; because the fresh
// subscription starts from the advanced cursor, that resubscribe is lossless
// (this is what a manual restart proved during the 2026-11 outage).  A negative
// IdleTimeout disables the deadline.
func (observer *Observer) session(ctx context.Context) error {
	observer.mu.Lock()
	since := observer.lastSeen
	kinds := append([]int(nil), observer.config.Kinds...)
	probes := append([]int(nil), observer.config.ProbeKinds...)
	stores := append([]int(nil), observer.config.StoreKinds...)
	observer.mu.Unlock()

	// Three categories, three anchors. A kind named in more than one list gets
	// ONE filter and the precedence handle() uses: Kinds, then ProbeKinds,
	// then StoreKinds (ProbeKinds and StoreKinds may not overlap at all --
	// NewObserver refuses that by name).
	//
	//   - a submitted kind resumes from the durable cursor;
	//   - a probe asks a recent window: a cursor can lag days, and replaying
	//     every state commitment since then would flood the session;
	//   - a store kind (the join layer) asks the STORE'S OWN retention window.
	//     It must NOT use the auction cursor: that cursor advances on unrelated
	//     create/bid traffic, so a request retained before that traffic
	//     committed would fall outside the restart's window, be lost, and leave
	//     its later approvals as orphans. storeTTL is the store's own bound, so
	//     the window covers every request it could still hold and cannot be
	//     advanced past one by anything but time.
	subscribed := map[int]bool{}
	filters := make([]nostr.Filter, 0, len(kinds)+len(probes)+len(stores))
	// One clock read for the store anchor, so every store kind asks from the
	// same instant (and a cursor read cannot drift between filters).
	storeFrom := observer.storeAnchor(time.Now())
	for _, kind := range append(append(append([]int(nil), kinds...), probes...), stores...) {
		if subscribed[kind] {
			continue
		}
		subscribed[kind] = true
		filter := nostr.Filter{Kinds: []int{kind}}
		switch {
		case kindIn(kinds, kind):
			if !since.IsZero() {
				// One second of slack so an event created in the same second as
				// the last one seen is not skipped by the boundary.
				stamp := nostr.Timestamp(since.Unix() - 1)
				filter.Since = &stamp
			}
		case observer.probeKind(kind):
			// A probe is anchored near now, never at the durable cursor: the
			// cursor can sit hours or days behind while no auction traffic
			// arrives, and replaying every state commitment since then would
			// flood the session and delay the real events it exists to carry.
			// A window a little wider than the idle deadline still proves the
			// socket is moving bytes, and bounds the replay to that window.
			stamp := nostr.Timestamp(time.Now().Add(-probeWindow(observer.config.IdleTimeout)).Unix())
			filter.Since = &stamp
		case observer.storeKind(kind):
			// A store kind asks the STORE'S OWN anchor: its own durable
			// cursor clamped to the retention window, never the auction
			// cursor (see ObserverConfig.StoreKinds and storeAnchor).
			stamp := nostr.Timestamp(storeFrom.Unix())
			filter.Since = &stamp
		}
		filters = append(filters, filter)
	}

	observer.config.Logger.Printf("relay observer: subscribing to %s since=%s kinds=%v probe=%v store=%v", observer.config.URL, describeSince(since), kinds, probes, stores)
	subscription, err := observer.connect(ctx, observer.config.URL, filters)
	if err != nil {
		return err
	}
	observer.setSubscribed(true)
	defer func() {
		observer.setSubscribed(false)
		subscription.Close()
	}()

	idle := observer.config.IdleTimeout
	var timer *time.Timer
	var idleC <-chan time.Time
	if idle > 0 {
		timer = time.NewTimer(idle)
		idleC = timer.C
		defer timer.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-idleC:
			return fmt.Errorf("subscription to %s idle for %s; resubscribing", observer.config.URL, idle)
		case event, ok := <-subscription.Events:
			if !ok {
				return subscription.CloseReason()
			}
			if event == nil {
				continue
			}
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(idle)
			}
			observer.handle(ctx, event)
		}
	}
}

// handle verifies and submits one event.  A verification failure is a drop, not
// a crash: a hostile or malformed event must not take a validator's observer
// down, and the chain would reject it anyway.
func (observer *Observer) handle(ctx context.Context, event *nostr.Event) {
	// Every frame that reaches this function -- a real kind or a probe -- is
	// proof the socket is still carrying bytes, so the last-frame time is
	// recorded before anything can drop the event.
	observer.recordFrame()
	signed := toChainEvent(event)
	if observer.probeKind(signed.Kind) {
		// A liveness frame: the relay already stores every validator's state
		// commitment, so one arriving is the round trip that keeps the session
		// alive.  It is never submitted, never enters the id de-dupe set, and
		// never advances the cursor, which is what keeps it free of any chain
		// effect.  (It must not be logged as an unsupported kind either.)
		return
	}
	if observer.storeKind(signed.Kind) {
		// A store kind: subscribed and RETAINED, never submitted. retain()
		// verifies it and, for a join kind, PARSES it once -- the parse is the
		// verification, and holding its result is what lets a GET do no
		// cryptography. An unverifiable payload is dropped rather than stored.
		// It never enters the id de-dupe set and never advances the cursor:
		// the chain settles nothing about it.
		observer.retain(signed)
		return
	}
	// The same gate decodeTx applies: canonical serializer + Schnorr verify.
	// Verifying here means a relay can forward garbage cheaply without ever
	// reaching this node's mempool.
	if err := signed.Verify(); err != nil {
		observer.config.Logger.Printf("relay observer: dropping unverifiable event %s: %v", event.ID, err)
		return
	}
	if !IsRelayKind(signed.Kind) {
		observer.config.Logger.Printf("relay observer: dropping unsupported kind %d (%s)", signed.Kind, event.ID)
		return
	}
	observer.mu.Lock()
	if _, duplicate := observer.seenIDs[event.ID]; duplicate {
		observer.mu.Unlock()
		return
	}
	observer.seenIDs[event.ID] = struct{}{}
	observer.mu.Unlock()

	result, err := observer.config.Submitter.SubmitEvent(ctx, signed)
	if err != nil {
		observer.recordError(fmt.Errorf("submit %s: %w", event.ID, err))
		// An application rejection is queued too: the committed state it was
		// decided against may move (a bid published before its create's block),
		// so the worker retries it a bounded number of times.
		if IsTransientSubmit(err) || IsAppRejection(err) {
			if observer.workerRunning() {
				// Keep the id in seenIDs: the event is queued, and a relay
				// replay of it must not queue a second copy.  The retry worker
				// owns it from here.
				observer.config.Logger.Printf("relay observer: submit failed for %s (retrying): %v", event.ID, err)
				// Mark it unsettled BEFORE queueing: a later event settling out
				// of order must not advance the cursor past this one.
				observer.markPending()
				observer.queue.push(signed)
				return
			}
			// No worker (a bare HandleForTest): keep the pre-retry behaviour of
			// forgetting the id, so a reconnect's replay tries again.
			observer.forget([]Event{signed})
			observer.config.Logger.Printf("relay observer: submit failed for %s: %v", event.ID, err)
			return
		}
		// A terminal rejection is an answer: drop the event, record it, and let
		// the cursor move past it so it is never re-read.
		observer.droppedEvent(signed, err, false)
		return
	}
	observer.committed(signed, result, false)
}

// probeKind reports whether kind is subscribed only for liveness: named in
// ProbeKinds and not in Kinds.  Such an event is proof the socket is alive but
// has no chain effect, so handle() records the frame and returns.
func (observer *Observer) probeKind(kind int) bool {
	for _, real := range observer.config.Kinds {
		if real == kind {
			return false
		}
	}
	for _, probe := range observer.config.ProbeKinds {
		if probe == kind {
			return true
		}
	}
	return false
}

// storeKind reports whether kind is subscribed-and-retained but never
// submitted: named in StoreKinds and not in Kinds.  Kinds wins, so a kind that
// is promoted to a chain fact stops being stored and starts being submitted
// with no second place to change.
func (observer *Observer) storeKind(kind int) bool {
	for _, real := range observer.config.Kinds {
		if real == kind {
			return false
		}
	}
	for _, stored := range observer.config.StoreKinds {
		if stored == kind {
			return true
		}
	}
	return false
}

// StoredJoin is one retained store-kind event: the wire event, with the parsed
// record for a join kind. The parse happens ONCE, here in retain(), on the same
// bytes just verified, so the operator view is built without re-verifying every
// retained signature on every GET.
type StoredJoin struct {
	Event    Event
	Request  *JoinRequest
	Approval *JoinApproval
}

// retain keeps one verified store-kind event. De-duplicated by id, so a
// reconnect's replay (which re-reads the store's own window, because a store
// kind never advances the auction cursor) does not accumulate copies. It is
// deliberately NOT recorded as seen or settled: the submit path's bookkeeping
// is not this path's.
//
// The join kinds are parsed BEFORE they are stored. That parse is the
// verification (ParseJoinRequest/ParseJoinApproval check the Schnorr signature
// and the content bound), so an unverifiable or oversize event never reaches
// the store, and the verified result is what PendingJoinsStored reads. A caller
// cannot assert "this was verified": there is no such parameter.
//
// The pairing kinds are parsed by the same rule (ParsePairAnnounce /
// ParsePairRequest / ParsePairAccept), which is also where the roster_pubkey ==
// signer binding is enforced. A mis-signed pairing event is DROPPED here, by
// name, before it can appear in the pending-pairs view.
func (observer *Observer) retain(event Event) {
	switch event.Kind {
	case KindPairAnnounce, KindPairRequest, KindPairAccept:
		observer.retainPair(event)
		return
	}
	item := StoredJoin{Event: event}
	switch event.Kind {
	case KindJoinRequest:
		request, err := ParseJoinRequest(&event)
		if err != nil {
			observer.config.Logger.Printf("relay observer: dropping join request %s: %v", event.ID, err)
			return
		}
		item.Request = request
	case KindJoinApprove:
		approval, err := ParseJoinApproval(&event)
		if err != nil {
			observer.config.Logger.Printf("relay observer: dropping join approval %s: %v", event.ID, err)
			return
		}
		item.Approval = approval
	default:
		// A store kind that is not part of the join layer: retained raw, but
		// still only if its signature verifies, because the node acts on what
		// it keeps.
		if err := event.Verify(); err != nil {
			observer.config.Logger.Printf("relay observer: dropping unverifiable store event %s: %v", event.ID, err)
			return
		}
	}
	observer.store(item)
}

// store inserts one retained event and prunes the store to its bounds.
func (observer *Observer) store(item StoredJoin) {
	now := time.Now()
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if _, duplicate := observer.stored[item.Event.ID]; duplicate {
		return
	}
	observer.stored[item.Event.ID] = item
	observer.pruneLocked(now)
}

// pruneLocked enforces storeTTL and storeMaxEvents.
//
// The TTL is measured on the event's OWN created_at: that is the clock the
// subscription window uses, so "still retained" and "inside the window a
// restart asks for" stay the same predicate. An event dated in the future is
// not TTL-pruned (a signer chooses created_at); the cap is what bounds those.
//
// The cap evicts the oldest by (created_at, id). Deterministic deletion matters
// even here: the set an operator sees must not depend on map iteration order
// (LESSONS §2).
func (observer *Observer) pruneLocked(now time.Time) {
	cutoff := storeWindowStart(now).Unix()
	for id, item := range observer.stored {
		if item.Event.CreatedAt < cutoff {
			delete(observer.stored, id)
		}
	}
	if len(observer.stored) <= storeMaxEvents {
		return
	}
	ids := make([]string, 0, len(observer.stored))
	for id := range observer.stored {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := observer.stored[ids[i]].Event, observer.stored[ids[j]].Event
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids[:len(ids)-storeMaxEvents] {
		delete(observer.stored, id)
	}
}

// StoredJoins returns the retained store-kind events and their parsed records
// in a deterministic order (created_at, then id), so a caller building an
// operator view from them cannot inherit the map's iteration order.
func (observer *Observer) StoredJoins() []StoredJoin {
	now := time.Now()
	observer.mu.Lock()
	// Prune on read as well as on write: a node that stops receiving join
	// traffic must not keep an expired request until the next arrival.
	observer.pruneLocked(now)
	out := make([]StoredJoin, 0, len(observer.stored))
	for _, item := range observer.stored {
		out = append(out, item)
	}
	observer.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Event.CreatedAt != out[j].Event.CreatedAt {
			return out[i].Event.CreatedAt < out[j].Event.CreatedAt
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return out
}

// StoredEvents is StoredJoins reduced to the wire events. It is kept for
// callers (and tests) that want the payloads without the parse.
func (observer *Observer) StoredEvents() []Event {
	stored := observer.StoredJoins()
	out := make([]Event, 0, len(stored))
	for _, item := range stored {
		out = append(out, item.Event)
	}
	return out
}

// retainPair keeps one verified pairing event: parse, store, advance the
// pairing cursor. The parse is the verification AND the signer binding, so an
// event whose roster_pubkey is not its signer never reaches storedPairs.
func (observer *Observer) retainPair(event Event) {
	item := StoredPair{Event: event}
	var err error
	switch event.Kind {
	case KindPairAnnounce:
		item.Announce, err = ParsePairAnnounce(&event)
	case KindPairRequest:
		item.Request, err = ParsePairRequest(&event)
	case KindPairAccept:
		item.Accept, err = ParsePairAccept(&event)
	default:
		err = fmt.Errorf("%w: kind %d is not a pairing kind", ErrPairBadSchema, event.Kind)
	}
	if err != nil {
		observer.config.Logger.Printf("relay observer: dropping pairing event %s: %v", event.ID, err)
		return
	}
	if !observer.storePair(item) {
		return
	}
	// The STORE'S OWN cursor, advanced only for an event that was actually
	// retained. The auction cursor is not touched: these kinds are not chain
	// facts, and a shared cursor loses stored events (Item 5 audit).
	if observer.config.StoreCursor != nil {
		if err := observer.config.StoreCursor.Advance(observer.config.URL, event.CreatedAt, event.ID); err != nil {
			observer.config.Logger.Printf("relay observer: store cursor advance failed for %s: %v", event.ID, err)
		}
	}
}

// storePair inserts one retained pairing event and prunes its store to the
// bounds. It reports whether the event is in the store afterwards (an event
// older than storeTTL is inserted and immediately pruned, and must not advance
// the cursor past a window the next restart will ask for).
func (observer *Observer) storePair(item StoredPair) bool {
	now := time.Now()
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if _, duplicate := observer.storedPairs[item.Event.ID]; duplicate {
		return true
	}
	observer.storedPairs[item.Event.ID] = item
	observer.prunePairsLocked(now)
	_, retained := observer.storedPairs[item.Event.ID]
	return retained
}

// prunePairsLocked enforces storeTTL and storeMaxEvents for the pairing store,
// on the event's own created_at -- the same clock the subscription asks from,
// so "still retained" and "inside the restart window" stay one predicate. The
// cap evicts the oldest by (created_at, id), deterministically.
func (observer *Observer) prunePairsLocked(now time.Time) {
	cutoff := storeWindowStart(now).Unix()
	for id, item := range observer.storedPairs {
		if item.Event.CreatedAt < cutoff {
			delete(observer.storedPairs, id)
		}
	}
	if len(observer.storedPairs) <= storeMaxEvents {
		return
	}
	ids := make([]string, 0, len(observer.storedPairs))
	for id := range observer.storedPairs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := observer.storedPairs[ids[i]].Event, observer.storedPairs[ids[j]].Event
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids[:len(ids)-storeMaxEvents] {
		delete(observer.storedPairs, id)
	}
}

// StoredPairs returns the retained pairing events and their parsed records in a
// deterministic order (created_at, then id).
func (observer *Observer) StoredPairs() []StoredPair {
	now := time.Now()
	observer.mu.Lock()
	// Prune on read as well as on write: a node that stops receiving pairing
	// traffic must not keep an expired announce until the next arrival.
	observer.prunePairsLocked(now)
	out := make([]StoredPair, 0, len(observer.storedPairs))
	for _, item := range observer.storedPairs {
		out = append(out, item)
	}
	observer.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Event.CreatedAt != out[j].Event.CreatedAt {
			return out[i].Event.CreatedAt < out[j].Event.CreatedAt
		}
		return out[i].Event.ID < out[j].Event.ID
	})
	return out
}

// workerRunning reports whether the retry worker is live; without it a
// transient failure has to fall back to the reconnect replay.
func (observer *Observer) workerRunning() bool {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	return observer.workerActive
}

// committed records a successful submission: it advances lastSeen, counts the
// event, notifies OnSubmit, and settles the cursor.  fromQueue says whether the
// event came out of the retry queue (and so releases one pending slot).
func (observer *Observer) committed(event Event, result SubmitResult, fromQueue bool) {
	observer.mu.Lock()
	if created := time.Unix(event.CreatedAt, 0); created.After(observer.lastSeen) {
		observer.lastSeen = created
	}
	observer.submitted++
	observer.mu.Unlock()
	if observer.config.OnSubmit != nil {
		observer.config.OnSubmit(event, result)
	}
	observer.settle(event, fromQueue)
	observer.config.Logger.Printf("relay observer: committed %s kind=%d height=%d", event.ID, event.Kind, result.Height)
}

// droppedEvent records a terminal rejection: the chain will never accept this
// event, so it is dropped (not retried) and settled past.
func (observer *Observer) droppedEvent(event Event, err error, fromQueue bool) {
	observer.mu.Lock()
	if created := time.Unix(event.CreatedAt, 0); created.After(observer.lastSeen) {
		observer.lastSeen = created
	}
	observer.dropped++
	observer.mu.Unlock()
	observer.settle(event, fromQueue)
	observer.config.Logger.Printf("relay observer: dropping %s: terminal rejection: %v", event.ID, err)
}

// settle records that an event is settled (committed or terminally dropped) and
// advances the durable cursor only once nothing is still queued or in flight.
//
// The cursor means "everything at or before this position is settled".  A crash
// must never resume past an event the observer had not finished with, so a later
// event settling out of order waits here until the older one drains, and the
// highest settled position is then flushed in one go.  A transient failure never
// reaches this function, so it is never persisted as settled.
//
// fromQueue says whether the event came out of the retry queue, which is what
// releases one pending slot; an event submitted straight from the receive loop
// was never pending.
func (observer *Observer) settle(event Event, fromQueue bool) {
	if observer.config.Cursor == nil {
		return
	}
	position := cursorEntry{CreatedAt: event.CreatedAt, EventID: event.ID}
	observer.mu.Lock()
	if fromQueue && observer.pending > 0 {
		observer.pending--
	}
	if !observer.settledSet || cursorAfter(position, observer.settled) {
		observer.settled, observer.settledSet = position, true
	}
	if observer.pending > 0 {
		// Something older is still unsettled: hold the position back rather
		// than skip over it.
		observer.mu.Unlock()
		return
	}
	position, observer.settledSet = observer.settled, false
	observer.mu.Unlock()
	if err := observer.config.Cursor.Advance(observer.config.URL, position.CreatedAt, position.EventID); err != nil {
		observer.recordError(fmt.Errorf("cursor advance %s: %w", position.EventID, err))
		observer.config.Logger.Printf("relay observer: cursor advance failed for %s: %v", position.EventID, err)
	}
}

// markPending registers an event handed to the retry queue as unsettled, so no
// other event's success can advance the cursor past it.
func (observer *Observer) markPending() {
	if observer.config.Cursor == nil {
		return
	}
	observer.mu.Lock()
	observer.pending++
	observer.mu.Unlock()
}

// cursorAfter reports whether a is a later position than b.
func cursorAfter(a, b cursorEntry) bool {
	if a.CreatedAt != b.CreatedAt {
		return a.CreatedAt > b.CreatedAt
	}
	return a.EventID > b.EventID
}

// Stats reports how many events this observer committed, the newest created_at
// it has seen, the last instant any frame arrived (real kind or probe), and the
// last transport error; readiness probes and tests use them.  A lastFrame that
// stops advancing while Subscribed() is true is exactly the half-open socket
// the idle deadline tears down.
func (observer *Observer) Stats() (submitted int, lastSeen time.Time, lastFrame time.Time, lastError error) {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	return observer.submitted, observer.lastSeen, observer.lastFrame, observer.lastError
}

// Dropped reports how many events were terminally rejected and dropped.
func (observer *Observer) Dropped() int {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	return observer.dropped
}

// HandleForTest runs one event through the same verification and submission path
// a live subscription uses, without a socket.  It exists so a delivery whose
// bytes a relay might refuse can still be tested at the verification boundary;
// production code reaches this path only through session().
func (observer *Observer) HandleForTest(ctx context.Context, event *nostr.Event) {
	observer.handle(ctx, event)
}

// Subscribed reports whether a relay subscription is currently open.  Tests and
// readiness probes use it to avoid publishing before the observer is listening
// (an ephemeral relay may drop an EVENT that has no matching subscriber).
func (observer *Observer) Subscribed() bool {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	return observer.subscribed
}

func (observer *Observer) setSubscribed(value bool) {
	observer.mu.Lock()
	observer.subscribed = value
	observer.mu.Unlock()
}

// recordFrame stamps the last-frame time: the instant any event -- real kind or
// probe -- was received.  It is separate from lastSeen (the newest created_at
// committed), so a subscription carrying only probes still shows it is alive.
func (observer *Observer) recordFrame() {
	observer.mu.Lock()
	observer.lastFrame = time.Now()
	observer.mu.Unlock()
}

func (observer *Observer) recordError(err error) {
	observer.mu.Lock()
	observer.lastError = err
	observer.mu.Unlock()
}

func describeSince(since time.Time) string {
	if since.IsZero() {
		return "beginning"
	}
	return since.UTC().Format(time.RFC3339)
}

// toChainEvent converts a go-nostr event into this module's wire form.  Tag
// order and values are preserved exactly: the event id is a hash over them, so
// any reordering or loss would invalidate a legitimate event.
func toChainEvent(event *nostr.Event) Event {
	converted := Event{
		ID:        event.ID,
		Pubkey:    event.PubKey,
		CreatedAt: int64(event.CreatedAt),
		Kind:      event.Kind,
		Content:   event.Content,
		Sig:       event.Sig,
	}
	converted.Tags = make([][]string, len(event.Tags))
	for index, tag := range event.Tags {
		converted.Tags[index] = append([]string(nil), tag...)
	}
	return converted
}

// SortedSubmissions returns the events a MemorySubmitter recorded in chain
// order; a small helper for tests and callers that want a stable ordering.
func SortedSubmissions(submitter *MemorySubmitter) []Event {
	events := submitter.Submissions()
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].CreatedAt != events[j].CreatedAt {
			return events[i].CreatedAt < events[j].CreatedAt
		}
		return events[i].ID < events[j].ID
	})
	return events
}
