package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"buglab/firecracker-poc/internal/registry"
	"buglab/firecracker-poc/internal/safety"
)

const (
	// DefaultPollInterval defines the fallback scan cadence against persisted registry state.
	DefaultPollInterval = 1 * time.Second
	// DefaultMaxWorkers bounds concurrent timeout-handling goroutines spawned by Watchdog.
	DefaultMaxWorkers = 4
)

// WatchdogConfig defines deterministic execution deadline supervision parameters.
type WatchdogConfig struct {
	MaxDuration  time.Duration
	PollInterval time.Duration
	MaxWorkers   int
}

// WatchdogOption configures optional Watchdog dependencies.
type WatchdogOption func(*Watchdog)

// WithWatchdogClock overrides the clock used by Watchdog for expiration and sleep timers.
func WithWatchdogClock(clk Clock) WatchdogOption {
	return func(w *Watchdog) {
		if clk != nil {
			w.clock = clk
		}
	}
}

// WithTimeoutObserver installs an optional callback invoked after a timeout attempt settles.
// Intended for deterministic test synchronization without sleeping.
func WithTimeoutObserver(fn func(runID string, rec registry.RunRecord, err error)) WatchdogOption {
	return func(w *Watchdog) {
		w.onTimeoutSettled = fn
	}
}

type trackedRun struct {
	deadline time.Time
}

// Watchdog supervises active runs, enforces configured maximum run durations,
// invokes graceful cancellation followed by forced termination escalation, deduplicates
// concurrent timeout workers for the same runID, and shuts down boundedly.
type Watchdog struct {
	manager          *Manager
	clock            Clock
	cfg              WatchdogConfig
	onTimeoutSettled func(runID string, rec registry.RunRecord, err error)

	mu         sync.Mutex
	tracked    map[string]trackedRun
	inFlight   map[string]struct{}
	sem        chan struct{}
	wakeCh     chan struct{}
	workerDone chan struct{}
	started    bool
	stopped    bool
	stopCh     chan struct{}
	loopDone   chan struct{}
	wg         sync.WaitGroup
}

// NewWatchdog creates a bounded timeout supervisor wired to manager.
func NewWatchdog(manager *Manager, cfg WatchdogConfig, opts ...WatchdogOption) (*Watchdog, error) {
	if manager == nil {
		return nil, ErrNilDependency
	}
	if cfg.MaxDuration <= 0 {
		return nil, fmt.Errorf("%w: Watchdog MaxDuration must be positive", ErrInvalidConfig)
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.MaxWorkers <= 0 {
		cfg.MaxWorkers = DefaultMaxWorkers
	}

	w := &Watchdog{
		manager:    manager,
		clock:      manager.clock,
		cfg:        cfg,
		tracked:    make(map[string]trackedRun),
		inFlight:   make(map[string]struct{}),
		sem:        make(chan struct{}, cfg.MaxWorkers),
		wakeCh:     make(chan struct{}, 1),
		workerDone: make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		loopDone:   make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}
	manager.attachTracker(w)
	return w, nil
}

// TrackRun registers runID started at startedAt to be timed out after cfg.MaxDuration.
// Implements Manager's internal runTracker hook.
func (w *Watchdog) TrackRun(runID string, startedAt time.Time) {
	if safety.ValidateRunID(runID) != nil {
		return
	}
	base := startedAt
	if base.IsZero() {
		base = w.clock.Now()
	}
	w.TrackWithDeadline(runID, base.UTC().Add(w.cfg.MaxDuration))
}

// TrackWithDeadline explicitly registers runID with a custom UTC expiration deadline.
func (w *Watchdog) TrackWithDeadline(runID string, deadline time.Time) {
	if safety.ValidateRunID(runID) != nil {
		return
	}
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	if deadline.IsZero() {
		deadline = w.clock.Now().UTC().Add(w.cfg.MaxDuration)
	} else {
		deadline = deadline.UTC()
	}
	w.tracked[runID] = trackedRun{deadline: deadline}
	w.mu.Unlock()
	w.signalWake()
}

// UntrackRun stops active monitoring of runID once settled.
func (w *Watchdog) UntrackRun(runID string) {
	w.mu.Lock()
	delete(w.tracked, runID)
	w.mu.Unlock()
}

func (w *Watchdog) signalWake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func (w *Watchdog) signalWorkerDone() {
	select {
	case w.workerDone <- struct{}{}:
	default:
	}
}

// Start launches the single Watchdog monitoring loop until Shutdown or ctx cancellation.
// Calling Start on a shut-down watchdog returns ErrWatchdogStopped.
func (w *Watchdog) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return ErrWatchdogStopped
	}
	if w.started {
		w.mu.Unlock()
		return fmt.Errorf("%w: watchdog already started", ErrInvalidConfig)
	}
	w.started = true
	w.mu.Unlock()

	go w.runLoop(ctx)
	return nil
}

func (w *Watchdog) runLoop(monitorCtx context.Context) {
	defer close(w.loopDone)

	for {
		select {
		case <-w.stopCh:
			return
		case <-monitorCtx.Done():
			return
		default:
		}

		w.dispatchDueAsync(monitorCtx)

		now := w.clock.Now().UTC()
		waitDur := w.nextWaitDuration(now)
		if waitDur <= 0 {
			// Yield to avoid spinning if capacity is temporarily saturated.
			select {
			case <-w.stopCh:
				return
			case <-monitorCtx.Done():
				return
			case <-w.workerDone:
			case <-w.wakeCh:
			default:
				// Drain nothing if nothing ready and PollInterval > 0; wait minimally.
				timer := w.clock.NewTimer(time.Millisecond)
				select {
				case <-w.stopCh:
					timer.Stop()
					return
				case <-monitorCtx.Done():
					timer.Stop()
					return
				case <-timer.C():
				case <-w.wakeCh:
					timer.Stop()
				case <-w.workerDone:
					timer.Stop()
				}
			}
			continue
		}

		timer := w.clock.NewTimer(waitDur)
		select {
		case <-w.stopCh:
			timer.Stop()
			return
		case <-monitorCtx.Done():
			timer.Stop()
			return
		case <-timer.C():
		case <-w.wakeCh:
			timer.Stop()
		case <-w.workerDone:
			timer.Stop()
		}
	}
}

func (w *Watchdog) nextWaitDuration(now time.Time) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()

	wait := w.cfg.PollInterval
	for runID, tr := range w.tracked {
		if _, busy := w.inFlight[runID]; busy {
			continue
		}
		rem := tr.deadline.Sub(now)
		if rem <= 0 {
			return 0
		}
		if rem < wait {
			wait = rem
		}
	}
	return wait
}

// ScanOnce inspects both tracked runs and persisted registry records for expired active
// runs, executes timeout handling up to MaxWorkers concurrently, and blocks until that
// bounded batch finishes.
func (w *Watchdog) ScanOnce(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.mu.Lock()
	stopped := w.stopped
	w.mu.Unlock()
	if stopped {
		return ErrWatchdogStopped
	}

	dueIDs, listErr := w.collectDueRunIDs(ctx)
	if len(dueIDs) == 0 {
		return listErr
	}

	var (
		mu   sync.Mutex
		errs []error
		wg   sync.WaitGroup
	)

	for _, runID := range dueIDs {
		if !w.tryClaimInFlight(runID) {
			continue
		}
		select {
		case w.sem <- struct{}{}:
		case <-ctx.Done():
			w.releaseInFlight(runID)
			mu.Lock()
			errs = append(errs, ctx.Err())
			mu.Unlock()
			goto waitGroup
		}

		wg.Add(1)
		id := runID
		go func() {
			defer wg.Done()
			defer func() { <-w.sem }()
			defer w.releaseInFlight(id)

			err := w.processExpiredRun(ctx, id)
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
	}

waitGroup:
	wg.Wait()
	if listErr != nil {
		errs = append(errs, listErr)
	}
	return errors.Join(errs...)
}

// NotifyTimeout triggers single-flight timeout processing for runID.
// If another worker is already handling runID, the duplicate request returns safely.
func (w *Watchdog) NotifyTimeout(ctx context.Context, runID, reason string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return err
	}
	w.mu.Lock()
	stopped := w.stopped
	w.mu.Unlock()
	if stopped {
		return ErrWatchdogStopped
	}
	if !w.tryClaimInFlight(runID) {
		// Another watchdog worker is already processing timeout for runID.
		return nil
	}
	defer w.releaseInFlight(runID)

	if reason == "" {
		reason = fmt.Sprintf("exceeded watchdog max duration (%s)", w.cfg.MaxDuration)
	}
	rec, err := w.manager.HandleTimeout(ctx, runID, reason)
	if w.onTimeoutSettled != nil {
		w.onTimeoutSettled(runID, rec, err)
	}
	if errors.Is(err, ErrInvalidTransition) || errors.Is(err, ErrTerminalState) {
		w.UntrackRun(runID)
		return nil
	}
	if err == nil {
		w.UntrackRun(runID)
	}
	return err
}

func (w *Watchdog) dispatchDueAsync(monitorCtx context.Context) {
	dueIDs, _ := w.collectDueRunIDs(monitorCtx)
	for _, runID := range dueIDs {
		w.mu.Lock()
		if w.stopped {
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()

		if !w.tryClaimInFlight(runID) {
			continue
		}

		select {
		case w.sem <- struct{}{}:
		default:
			// Worker capacity full; leave untracked from inFlight so next wake picks it up
			// without spawning unbounded goroutines.
			w.releaseInFlight(runID)
			return
		}

		w.wg.Add(1)
		id := runID
		go func() {
			defer w.wg.Done()
			defer func() {
				<-w.sem
				w.releaseInFlight(id)
				w.signalWorkerDone()
			}()
			// Detach worker completion from monitor loop cancellation so an in-flight
			// termination can finish forced kill cleanly while Shutdown waits on w.wg.
			workerCtx := context.WithoutCancel(monitorCtx)
			_ = w.processExpiredRun(workerCtx, id)
		}()
	}
}

func (w *Watchdog) processExpiredRun(ctx context.Context, runID string) error {
	reason := fmt.Sprintf("exceeded max duration (%s)", w.cfg.MaxDuration)
	rec, err := w.manager.HandleTimeout(ctx, runID, reason)
	if w.onTimeoutSettled != nil {
		w.onTimeoutSettled(runID, rec, err)
	}
	if err == nil || errors.Is(err, ErrInvalidTransition) || errors.Is(err, ErrTerminalState) {
		w.UntrackRun(runID)
		return nil
	}
	return err
}

func (w *Watchdog) collectDueRunIDs(ctx context.Context) ([]string, error) {
	now := w.clock.Now().UTC()
	dueMap := make(map[string]struct{})

	// Authoritative persisted state scan first so watchdog works across restarts even when
	// in-memory tracked state is absent.
	records, listErr := w.manager.ListRuns(ctx)
	persistedActive := make(map[string]registry.RunRecord, len(records))
	for _, rec := range records {
		persistedActive[rec.RunID] = rec
		if isWatchdogEligiblePersistedStatus(rec.Status) {
			w.mu.Lock()
			tr, hasExplicit := w.tracked[rec.RunID]
			w.mu.Unlock()
			deadline := rec.UpdatedAt.Add(w.cfg.MaxDuration)
			if hasExplicit {
				deadline = tr.deadline
			}
			if !now.Before(deadline) {
				dueMap[rec.RunID] = struct{}{}
			}
		}
	}

	w.mu.Lock()
	for runID, tr := range w.tracked {
		if rec, ok := persistedActive[runID]; ok {
			if rec.Status != registry.StatusRunning && rec.Status != registry.StatusConfigured && rec.Status != registry.StatusStopping {
				// Settled or not started yet in persisted registry; keep clean if terminal/settled.
				if registry.IsTerminalStatus(rec.Status) || rec.Status == registry.StatusFailed || rec.Status == registry.StatusStopped || rec.Status == registry.StatusQuarantined {
					delete(w.tracked, runID)
				}
				continue
			}
		}
		if !now.Before(tr.deadline) {
			dueMap[runID] = struct{}{}
		}
	}
	w.mu.Unlock()

	if len(dueMap) == 0 {
		return nil, listErr
	}
	out := make([]string, 0, len(dueMap))
	for id := range dueMap {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, listErr
}

func isWatchdogEligiblePersistedStatus(st registry.Status) bool {
	return st == registry.StatusConfigured || st == registry.StatusRunning || st == registry.StatusStopping
}

func (w *Watchdog) tryClaimInFlight(runID string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return false
	}
	if _, exists := w.inFlight[runID]; exists {
		return false
	}
	w.inFlight[runID] = struct{}{}
	return true
}

func (w *Watchdog) releaseInFlight(runID string) {
	w.mu.Lock()
	delete(w.inFlight, runID)
	w.mu.Unlock()
}

// TrackedCount reports how many runs are currently registered in the Watchdog's active set.
func (w *Watchdog) TrackedCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.tracked)
}

// Shutdown stops the Watchdog loop cleanly and waits for active timeout workers up to ctx.
func (w *Watchdog) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	w.mu.Lock()
	if !w.stopped {
		w.stopped = true
		close(w.stopCh)
	}
	wasStarted := w.started
	w.mu.Unlock()

	if wasStarted {
		select {
		case <-w.loopDone:
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
