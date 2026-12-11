package lifecycle

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"buglab/firecracker-poc/internal/cleanup"
	"buglab/firecracker-poc/internal/registry"
	"buglab/firecracker-poc/internal/safety"
)

type fakeTimer struct {
	clk      *fakeClock
	deadline time.Time
	ch       chan time.Time
	fired    bool
	stopped  bool
}

func (t *fakeTimer) C() <-chan time.Time {
	return t.ch
}

func (t *fakeTimer) Stop() bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	if t.fired || t.stopped {
		return false
	}
	t.stopped = true
	return true
}

// fakeClock provides thread-safe, deterministic manual time advancement for tests.
type fakeClock struct {
	mu          sync.Mutex
	now         time.Time
	timers      []*fakeTimer
	timerWaiter []chan struct{}
}

func newFakeClock(initial time.Time) *fakeClock {
	return &fakeClock{now: initial.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	t := &fakeTimer{
		clk:      c,
		deadline: c.now.Add(d),
		ch:       make(chan time.Time, 1),
	}
	if d <= 0 {
		t.fired = true
		t.ch <- c.now
	} else {
		c.timers = append(c.timers, t)
		for _, w := range c.timerWaiter {
			select {
			case w <- struct{}{}:
			default:
			}
		}
		c.timerWaiter = nil
	}
	c.mu.Unlock()
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	cur := c.now
	var remaining []*fakeTimer
	for _, t := range c.timers {
		if t.stopped || t.fired {
			continue
		}
		if !t.deadline.After(cur) {
			t.fired = true
			t.ch <- cur
			continue
		}
		remaining = append(remaining, t)
	}
	c.timers = remaining
	c.mu.Unlock()
}

func (c *fakeClock) ActiveTimers() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			count++
		}
	}
	return count
}

func (c *fakeClock) WaitForTimer(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		for _, t := range c.timers {
			if !t.stopped && !t.fired {
				c.mu.Unlock()
				return true
			}
		}
		if time.Now().After(deadline) {
			c.mu.Unlock()
			return false
		}
		ch := make(chan struct{}, 1)
		c.timerWaiter = append(c.timerWaiter, ch)
		c.mu.Unlock()

		select {
		case <-ch:
		case <-time.After(time.Until(deadline)):
			return c.ActiveTimers() > 0
		}
	}
}

// memRegistry is a portable in-memory RunRegistry test double enforcing the exact
// state-transition rules of internal/registry for cross-platform unit and fault-injection tests.
type memRegistry struct {
	mu      sync.Mutex
	clock   Clock
	runs    map[string]registry.RunRecord
	recover registry.RecoveryReport

	createErr  error
	getErr     error
	listErr    error
	recoverErr error
	updateHook func(call int, runID string, req registry.UpdateRequest) error
	updateCall int
}

func newMemRegistry(clk Clock) *memRegistry {
	return &memRegistry{
		clock: clk,
		runs:  make(map[string]registry.RunRecord),
	}
}

func (r *memRegistry) Create(runID string) (registry.RunRecord, error) {
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.createErr != nil {
		return registry.RunRecord{}, r.createErr
	}
	if _, exists := r.runs[runID]; exists {
		return registry.RunRecord{}, fmt.Errorf("%w: %s", registry.ErrDuplicateRunID, runID)
	}
	now := r.clock.Now().UTC()
	rec := registry.RunRecord{
		RunID:     runID,
		Status:    registry.StatusCreated,
		CreatedAt: now,
		UpdatedAt: now,
	}
	r.runs[runID] = rec
	return cloneRec(rec), nil
}

func (r *memRegistry) Get(runID string) (registry.RunRecord, error) {
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.getErr != nil {
		return registry.RunRecord{}, r.getErr
	}
	rec, ok := r.runs[runID]
	if !ok {
		return registry.RunRecord{}, fmt.Errorf("%w: %s", registry.ErrRunNotFound, runID)
	}
	return cloneRec(rec), nil
}

func (r *memRegistry) List() ([]registry.RunRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.listErr != nil {
		return nil, r.listErr
	}
	out := make([]registry.RunRecord, 0, len(r.runs))
	for _, rec := range r.runs {
		out = append(out, cloneRec(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].RunID < out[j].RunID
	})
	return out, nil
}

func (r *memRegistry) Update(runID string, req registry.UpdateRequest) (registry.RunRecord, error) {
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}
	if req.Status != "" && !registry.IsValidStatus(req.Status) {
		return registry.RunRecord{}, fmt.Errorf("%w: %q", registry.ErrInvalidStatus, req.Status)
	}
	if req.Recovery != nil && strings.TrimSpace(req.Recovery.Reason) == "" {
		return registry.RunRecord{}, fmt.Errorf("%w: recovery reason must not be empty", registry.ErrInvalidRecovery)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.updateCall++
	if r.updateHook != nil {
		if err := r.updateHook(r.updateCall, runID, req); err != nil {
			return registry.RunRecord{}, err
		}
	}
	rec, ok := r.runs[runID]
	if !ok {
		return registry.RunRecord{}, fmt.Errorf("%w: %s", registry.ErrRunNotFound, runID)
	}
	if registry.IsTerminalStatus(rec.Status) {
		return registry.RunRecord{}, fmt.Errorf("%w: terminal status %s is immutable", registry.ErrInvalidStatusTransition, rec.Status)
	}
	if req.Status != "" && req.Status != rec.Status {
		if !registry.CanTransition(rec.Status, req.Status) {
			return registry.RunRecord{}, fmt.Errorf("%w: %s -> %s", registry.ErrInvalidStatusTransition, rec.Status, req.Status)
		}
		rec.Status = req.Status
	}
	if req.ClearError {
		rec.Error = ""
	} else if req.Error != nil {
		rec.Error = *req.Error
	}
	now := r.clock.Now().UTC()
	if now.Before(rec.CreatedAt) || now.Before(rec.UpdatedAt) {
		return registry.RunRecord{}, registry.ErrInvalidTimestamp
	}
	if req.Recovery != nil {
		cp := *req.Recovery
		if cp.RecordedAt.IsZero() {
			cp.RecordedAt = now
		}
		rec.Recovery = &cp
	}
	rec.UpdatedAt = now
	r.runs[runID] = rec
	return cloneRec(rec), nil
}

func (r *memRegistry) InspectTempFiles() ([]registry.TempFileFinding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]registry.TempFileFinding(nil), r.recover.TempFiles...), nil
}

func (r *memRegistry) Recover() (registry.RecoveryReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.recoverErr != nil {
		return r.recover, r.recoverErr
	}
	return r.recover, nil
}

func (r *memRegistry) seedRecord(rec registry.RunRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs[rec.RunID] = cloneRec(rec)
}

func cloneRec(rec registry.RunRecord) registry.RunRecord {
	out := rec
	if rec.Recovery != nil {
		cp := *rec.Recovery
		out.Recovery = &cp
	}
	return out
}

// spyCleaner wraps a real or configurable cleaner outcome for deterministic verification
// of cleanup deduplication, errors, and quarantine handling.
type spyCleaner struct {
	mu           sync.Mutex
	inner        RunCleaner
	callsByRun   map[string]int
	totalCalls   int
	results      map[string]cleanup.CleanupResult
	errs         map[string]error
	reconcileRep cleanup.ReconcileReport
	reconcileErr error
}

func newSpyCleaner(inner RunCleaner) *spyCleaner {
	return &spyCleaner{
		inner:      inner,
		callsByRun: make(map[string]int),
		results:    make(map[string]cleanup.CleanupResult),
		errs:       make(map[string]error),
	}
}

func (s *spyCleaner) CleanRun(runID string) (cleanup.CleanupResult, error) {
	s.mu.Lock()
	s.totalCalls++
	s.callsByRun[runID]++
	res, hasRes := s.results[runID]
	err := s.errs[runID]
	inner := s.inner
	s.mu.Unlock()

	if hasRes || err != nil {
		return res, err
	}
	if inner != nil {
		return inner.CleanRun(runID)
	}
	return cleanup.CleanupResult{RunID: runID, Outcome: cleanup.OutcomeCleaned}, nil
}

func (s *spyCleaner) ListQuarantined() ([]cleanup.QuarantineRecord, error) {
	s.mu.Lock()
	inner := s.inner
	s.mu.Unlock()
	if inner != nil {
		return inner.ListQuarantined()
	}
	return nil, nil
}

func (s *spyCleaner) ReconcileQuarantine() (cleanup.ReconcileReport, error) {
	s.mu.Lock()
	rep := s.reconcileRep
	err := s.reconcileErr
	inner := s.inner
	s.mu.Unlock()
	if err != nil {
		return rep, err
	}
	if inner != nil {
		return inner.ReconcileQuarantine()
	}
	return rep, nil
}

func (s *spyCleaner) Calls(runID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.callsByRun[runID]
}
