package lifecycle

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"buglab/firecracker-poc/internal/cleanup"
	"buglab/firecracker-poc/internal/registry"
	"buglab/firecracker-poc/internal/safety"
)

func TestManagerValidationAndFullHappyLifecycle(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter(WithAutoSuccess())

	if _, err := NewManager(nil, cleaner, adapter); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("NewManager(nil store) error = %v, want %v", err, ErrNilDependency)
	}
	if _, err := NewManager(store, nil, adapter); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("NewManager(nil cleaner) error = %v, want %v", err, ErrNilDependency)
	}
	if _, err := NewManager(store, cleaner, nil); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("NewManager(nil adapter) error = %v, want %v", err, ErrNilDependency)
	}
	if _, err := NewManager(store, cleaner, adapter, WithGracePeriod(0)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewManager(zero grace) error = %v, want %v", err, ErrInvalidConfig)
	}
	if _, err := NewManager(store, cleaner, adapter, WithDefaultMaxDuration(-time.Second)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewManager(neg max duration) error = %v, want %v", err, ErrInvalidConfig)
	}

	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ctx := context.Background()

	// Invalid run IDs must be rejected by safety.ValidateRunID.
	if _, cErr := mgr.CreateRun(ctx, ""); !errors.Is(cErr, safety.ErrEmptyRunID) {
		t.Fatalf("CreateRun empty error = %v, want %v", cErr, safety.ErrEmptyRunID)
	}
	for _, badID := range []string{"../escape", "RunUpper", "bad_underscore"} {
		if _, cErr := mgr.CreateRun(ctx, badID); !errors.Is(cErr, safety.ErrInvalidRunIDChar) {
			t.Fatalf("CreateRun(%q) error = %v, want %v", badID, cErr, safety.ErrInvalidRunIDChar)
		}
	}

	const runID = "poc-run-happy-01"
	rec, err := mgr.CreateRun(ctx, runID)
	if err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	if rec.Status != registry.StatusCreated {
		t.Fatalf("CreateRun status = %s, want CREATED", rec.Status)
	}

	clk.Advance(time.Second)
	rec, err = mgr.StartRun(ctx, ExecutionConfig{RunID: runID, HealthMessage: "PING:" + runID})
	if err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	if rec.Status != registry.StatusRunning {
		t.Fatalf("StartRun status = %s, want RUNNING", rec.Status)
	}
	if adapter.StartCalls(runID) != 1 {
		t.Fatalf("adapter.StartCalls = %d, want 1", adapter.StartCalls(runID))
	}

	st, err := mgr.GetStatus(ctx, runID)
	if err != nil {
		t.Fatalf("GetStatus error: %v", err)
	}
	if !st.ActiveInProcess || st.Record.Status != registry.StatusRunning {
		t.Fatalf("unexpected GetStatus = %+v", st)
	}

	clk.Advance(time.Second)
	rec, err = mgr.CompleteRun(ctx, runID)
	if err != nil {
		t.Fatalf("CompleteRun error: %v", err)
	}
	if rec.Status != registry.StatusStopped {
		t.Fatalf("CompleteRun status = %s, want STOPPED", rec.Status)
	}

	// Duplicate completion must be idempotent without mutating UpdatedAt or erroring.
	clk.Advance(time.Second)
	dupRec, err := mgr.CompleteRun(ctx, runID)
	if err != nil {
		t.Fatalf("duplicate CompleteRun error: %v", err)
	}
	if dupRec.Status != registry.StatusStopped || !dupRec.UpdatedAt.Equal(rec.UpdatedAt) {
		t.Fatalf("duplicate CompleteRun mutated record: got %+v, want %+v", dupRec, rec)
	}

	// InitiateCleanup cleans once and moves STOPPED -> CLEANED; repeat calls never call CleanRun again.
	clk.Advance(time.Second)
	cleanSum, err := mgr.InitiateCleanup(ctx, runID)
	if err != nil {
		t.Fatalf("InitiateCleanup #1 error: %v", err)
	}
	if cleanSum.Record.Status != registry.StatusCleaned || cleanSum.AlreadyCleaned {
		t.Fatalf("unexpected cleanup #1 summary: %+v", cleanSum)
	}

	cleanSum2, err := mgr.InitiateCleanup(ctx, runID)
	if err != nil {
		t.Fatalf("InitiateCleanup #2 error: %v", err)
	}
	if !cleanSum2.AlreadyCleaned || cleanSum2.Record.Status != registry.StatusCleaned {
		t.Fatalf("unexpected cleanup #2 summary: %+v", cleanSum2)
	}
	if cleaner.Calls(runID) != 1 {
		t.Fatalf("cleaner.CleanRun called %d times, want 1", cleaner.Calls(runID))
	}

	// Terminal state CLEANED must reject all further lifecycle mutations.
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runID}); !errors.Is(err, ErrTerminalState) {
		t.Fatalf("StartRun on CLEANED error = %v, want %v", err, ErrTerminalState)
	}
	if _, err := mgr.CompleteRun(ctx, runID); !errors.Is(err, ErrTerminalState) {
		t.Fatalf("CompleteRun on CLEANED error = %v, want %v", err, ErrTerminalState)
	}
	if _, err := mgr.FailRun(ctx, runID, "late fail"); !errors.Is(err, ErrTerminalState) {
		t.Fatalf("FailRun on CLEANED error = %v, want %v", err, ErrTerminalState)
	}
	if _, err := mgr.RequestCancellation(ctx, runID, "late cancel"); !errors.Is(err, ErrTerminalState) {
		t.Fatalf("RequestCancellation on CLEANED error = %v, want %v", err, ErrTerminalState)
	}
	if _, err := mgr.HandleTimeout(ctx, runID, "late timeout"); !errors.Is(err, ErrTerminalState) {
		t.Fatalf("HandleTimeout on CLEANED error = %v, want %v", err, ErrTerminalState)
	}
}

func TestManagerRequiresExplicitAdapterSuccess(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	// Do NOT enable WithAutoSuccess: WaitResult will not confirm success on its own.
	adapter := NewMockAdapter()
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ctx := context.Background()
	const runA = "run-no-success-a"
	if _, err := mgr.CreateRun(ctx, runA); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	// Completing before starting is an invalid state transition.
	if _, err := mgr.CompleteRun(ctx, runA); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("CompleteRun before Start error = %v, want %v", err, ErrInvalidTransition)
	}

	clk.Advance(time.Second)
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runA}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}

	// Cleanup must be refused while RUNNING.
	if _, err := mgr.InitiateCleanup(ctx, runA); !errors.Is(err, ErrRunStillActive) {
		t.Fatalf("InitiateCleanup while RUNNING error = %v, want %v", err, ErrRunStillActive)
	}
	if cleaner.Calls(runA) != 0 {
		t.Fatalf("cleaner called while RUNNING: %d", cleaner.Calls(runA))
	}

	// If caller ctx times out while WaitResult has not produced an explicit result, stay RUNNING (not STOPPED).
	waitCtx, cancelWait := context.WithTimeout(ctx, 15*time.Millisecond)
	defer cancelWait()
	if _, err := mgr.CompleteRun(waitCtx, runA); !errors.Is(err, ErrExecutionNotSucceeded) {
		t.Fatalf("CompleteRun while adapter pending error = %v, want %v", err, ErrExecutionNotSucceeded)
	}
	st, err := mgr.GetStatus(ctx, runA)
	if err != nil {
		t.Fatalf("GetStatus error: %v", err)
	}
	if st.Record.Status != registry.StatusRunning {
		t.Fatalf("status after pending WaitResult = %s, want RUNNING", st.Record.Status)
	}

	// Explicit failure result from adapter must transition to FAILED, never STOPPED.
	adapter.EmitFailure(runA, "boot marker missing", nil)
	clk.Advance(time.Second)
	failedRec, err := mgr.CompleteRun(ctx, runA)
	if !errors.Is(err, ErrExecutionNotSucceeded) {
		t.Fatalf("CompleteRun after failed result error = %v, want %v", err, ErrExecutionNotSucceeded)
	}
	if failedRec.Status != registry.StatusFailed {
		t.Fatalf("status after failed adapter report = %s, want FAILED", failedRec.Status)
	}
}

func TestManagerAdapterStartFailureRedactsSecretsAndPersistsFailed(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithSecrets("global-secret-xyz"))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ctx := context.Background()
	const runID = "run-start-fail-01"
	const secretVal = "per-run-token-999"
	adapter.SetRunBehavior(runID, MockRunBehavior{
		StartErr: errors.New("jailer failed with token=" + secretVal + " and global-secret-xyz"),
	})

	if _, err := mgr.CreateRun(ctx, runID); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	clk.Advance(time.Second)
	rec, err := mgr.StartRun(ctx, ExecutionConfig{
		RunID:   runID,
		Secrets: []string{secretVal},
	})
	if err == nil {
		t.Fatal("expected StartRun error, got nil")
	}
	if rec.Status != registry.StatusFailed {
		t.Fatalf("status after Start failure = %s, want FAILED", rec.Status)
	}
	if strings.Contains(rec.Error, secretVal) || strings.Contains(rec.Error, "global-secret-xyz") {
		t.Fatalf("persisted error leaked secret: %q", rec.Error)
	}
	if !strings.Contains(rec.Error, "[REDACTED]") {
		t.Fatalf("expected redaction marker in persisted error, got %q", rec.Error)
	}
}

func TestManagerDuplicateAndConcurrentCancellation(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(2*time.Second))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ctx := context.Background()
	const runID = "run-dup-cancel-01"
	inGraceCh := make(chan struct{})
	releaseGraceCh := make(chan struct{})
	adapter.SetRunBehavior(runID, MockRunBehavior{
		GracefulStopHook: func(ctx context.Context, id string) {
			close(inGraceCh)
			<-releaseGraceCh
		},
	})

	if _, err := mgr.CreateRun(ctx, runID); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runID}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}

	const workers = 6
	var wg sync.WaitGroup
	errs := make([]error, workers)
	recs := make([]registry.RunRecord, workers)

	// Start first cancellation and pause deterministically inside RequestGracefulStop.
	wg.Add(1)
	go func() {
		defer wg.Done()
		recs[0], errs[0] = mgr.RequestCancellation(ctx, runID, "user cancelled")
	}()
	<-inGraceCh

	// Launch concurrent duplicate cancellations while graceful termination is in flight.
	clk.Advance(time.Second)
	for i := 1; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			recs[i], errs[i] = mgr.RequestCancellation(ctx, runID, "duplicate cancel")
		}()
	}

	// Give concurrent callers time to enter the terminationInFlight wait path, then release stop.
	time.Sleep(10 * time.Millisecond)
	close(releaseGraceCh)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d RequestCancellation error: %v", i, errs[i])
		}
		if recs[i].Status != registry.StatusStopped {
			t.Fatalf("worker %d status = %s, want STOPPED (cancelled)", i, recs[i].Status)
		}
	}
	if calls := adapter.GracefulStopCalls(runID); calls != 1 {
		t.Fatalf("GracefulStopCalls = %d, want 1", calls)
	}

	// Subsequent sequential cancellation must also remain idempotent.
	againRec, err := mgr.RequestCancellation(ctx, runID, "third cancel")
	if err != nil {
		t.Fatalf("third RequestCancellation error: %v", err)
	}
	if againRec.Status != registry.StatusStopped || adapter.GracefulStopCalls(runID) != 1 {
		t.Fatalf("unexpected third cancel result rec=%+v calls=%d", againRec, adapter.GracefulStopCalls(runID))
	}

	// Cancelled run must reject late completion attempts.
	adapter.EmitSuccess(runID, "late-boot-ok")
	if _, err := mgr.CompleteRun(ctx, runID); !errors.Is(err, ErrLateSuccessRejected) {
		t.Fatalf("CompleteRun on cancelled run error = %v, want %v", err, ErrLateSuccessRejected)
	}
}

func TestManagerAdapterTerminationFailureAndRegistryPersistenceFailures(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(2*time.Second))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ctx := context.Background()
	const runTermFail = "run-term-fail-01"
	adapter.SetRunBehavior(runTermFail, MockRunBehavior{
		GracefulStopErr:   errors.New("vsock closed"),
		ForceTerminateErr: errors.New("cgroup kill failed"),
	})

	if _, err := mgr.CreateRun(ctx, runTermFail); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runTermFail}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	clk.Advance(time.Second)
	rec, cancelErr := mgr.RequestCancellation(ctx, runTermFail, "operator stop")
	if !errors.Is(cancelErr, ErrForceTerminateFailed) || !errors.Is(cancelErr, ErrGracefulStopFailed) {
		t.Fatalf("expected graceful+force termination error, got %v", cancelErr)
	}
	if rec.Status != registry.StatusFailed {
		t.Fatalf("status after failed termination = %s, want FAILED", rec.Status)
	}
	if got, want := strings.Join(adapter.Events(runTermFail), ","), "start,graceful_stop,force_terminate"; got != want {
		t.Fatalf("adapter event sequence = %q, want %q", got, want)
	}

	// Test registry persistence failure while transitioning CONFIGURED -> RUNNING:
	// adapter starts, Update fails, Manager must roll back by stopping adapter cleanly.
	store2 := newMemRegistry(clk)
	adapter2 := NewMockAdapter()
	mgr2, err := NewManager(store2, cleaner, adapter2, WithClock(clk), WithGracePeriod(time.Second))
	if err != nil {
		t.Fatalf("NewManager 2 error: %v", err)
	}

	const runRegFail = "run-reg-fail-01"
	if _, err := mgr2.CreateRun(ctx, runRegFail); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	injectedErr := errors.New("simulated post-rename dir fsync failure")
	store2.updateHook = func(call int, id string, req registry.UpdateRequest) error {
		if id == runRegFail && req.Status == registry.StatusRunning {
			return injectedErr
		}
		return nil
	}

	clk.Advance(time.Second)
	if _, err := mgr2.StartRun(ctx, ExecutionConfig{RunID: runRegFail}); !errors.Is(err, injectedErr) {
		t.Fatalf("StartRun when Update(RUNNING) fails error = %v, want %v", err, injectedErr)
	}
	if adapter2.GracefulStopCalls(runRegFail) != 1 {
		t.Fatalf("expected rollback GracefulStopCalls = 1, got %d", adapter2.GracefulStopCalls(runRegFail))
	}
	persisted, err := store2.Get(runRegFail)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if persisted.Status != registry.StatusConfigured {
		t.Fatalf("persisted status after rollback = %s, want CONFIGURED", persisted.Status)
	}
}

func TestManagerCancelDuringInFlightStartNeverPromotesRunning(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(time.Second))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	ctx := context.Background()
	const runID = "run-cancel-in-start-01"
	startedHookCh := make(chan struct{})
	releaseStartCh := make(chan struct{})
	adapter.SetRunBehavior(runID, MockRunBehavior{
		StartHook: func(ctx context.Context, cfg ExecutionConfig) {
			close(startedHookCh)
			<-releaseStartCh
		},
	})

	if _, err := mgr.CreateRun(ctx, runID); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}

	startErrCh := make(chan error, 1)
	go func() {
		_, sErr := mgr.StartRun(ctx, ExecutionConfig{RunID: runID})
		startErrCh <- sErr
	}()

	<-startedHookCh
	clk.Advance(time.Second)
	cancelRec, cancelErr := mgr.RequestCancellation(ctx, runID, "aborted mid-boot")
	if cancelErr != nil {
		t.Fatalf("RequestCancellation error: %v", cancelErr)
	}
	if cancelRec.Status != registry.StatusStopped {
		t.Fatalf("cancelRec status = %s, want STOPPED", cancelRec.Status)
	}

	close(releaseStartCh)
	startErr := <-startErrCh
	if !errors.Is(startErr, ErrLateSuccessRejected) {
		t.Fatalf("StartRun return after concurrent cancel = %v, want %v", startErr, ErrLateSuccessRejected)
	}
	finalRec, err := store.Get(runID)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if finalRec.Status == registry.StatusRunning {
		t.Fatalf("run leaked into RUNNING after cancellation: %+v", finalRec)
	}
}

func TestWatchdogGracefulExpiryAndEscalationDeterministicClock(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 11, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()

	const (
		maxDuration = 30 * time.Second
		gracePeriod = 5 * time.Second
	)
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(gracePeriod))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	settledCh := make(chan string, 4)
	wd, err := NewWatchdog(mgr, WatchdogConfig{
		MaxDuration:  maxDuration,
		PollInterval: 10 * time.Second,
		MaxWorkers:   2,
	}, WithWatchdogClock(clk), WithTimeoutObserver(func(runID string, rec registry.RunRecord, err error) {
		settledCh <- runID
	}))
	if err != nil {
		t.Fatalf("NewWatchdog error: %v", err)
	}

	ctx, cancelLoop := context.WithCancel(context.Background())
	defer cancelLoop()
	if err := wd.Start(ctx); err != nil {
		t.Fatalf("Watchdog.Start error: %v", err)
	}

	// Case 1: Run expires cleanly via graceful termination when deadline arrives.
	const runGrace = "run-wd-grace-01"
	if _, err := mgr.CreateRun(ctx, runGrace); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runGrace}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	if !clk.WaitForTimer(time.Second) {
		t.Fatal("watchdog did not register deterministic timer")
	}

	// Just before 30s deadline: must stay RUNNING.
	clk.Advance(29 * time.Second)
	if err := wd.ScanOnce(ctx); err != nil {
		t.Fatalf("ScanOnce at 29s error: %v", err)
	}
	st, err := mgr.GetStatus(ctx, runGrace)
	if err != nil {
		t.Fatalf("GetStatus error: %v", err)
	}
	if st.Record.Status != registry.StatusRunning {
		t.Fatalf("status before deadline = %s, want RUNNING", st.Record.Status)
	}

	// Cross 30s deadline: graceful stop succeeds, no ForceTerminate needed.
	clk.Advance(1 * time.Second)
	select {
	case id := <-settledCh:
		if id != runGrace {
			t.Fatalf("settled id = %s, want %s", id, runGrace)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for graceful watchdog settlement")
	}
	st, err = mgr.GetStatus(ctx, runGrace)
	if err != nil {
		t.Fatalf("GetStatus error: %v", err)
	}
	if st.Record.Status != registry.StatusFailed {
		t.Fatalf("status after watchdog graceful expiry = %s, want FAILED", st.Record.Status)
	}
	if adapter.GracefulStopCalls(runGrace) != 1 || adapter.ForceTerminateCalls(runGrace) != 0 {
		t.Fatalf("unexpected calls graceful=%d force=%d", adapter.GracefulStopCalls(runGrace), adapter.ForceTerminateCalls(runGrace))
	}

	// Case 2: Graceful stop hangs, grace period expires deterministically via fakeClock,
	// escalating to ForceTerminate.
	const runForce = "run-wd-force-01"
	graceEnteredCh := make(chan struct{})
	adapter.SetRunBehavior(runForce, MockRunBehavior{
		HangGracefulStop: true,
		GracefulStopHook: func(ctx context.Context, id string) {
			close(graceEnteredCh)
		},
	})
	if _, err := mgr.CreateRun(ctx, runForce); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runForce}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	if !clk.WaitForTimer(time.Second) {
		t.Fatal("watchdog timer not armed for runForce")
	}

	clk.Advance(maxDuration)
	select {
	case <-graceEnteredCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for graceful stop hook")
	}
	// Advance deterministic clock past 5s grace window so WaitResult fails with grace timeout.
	// Poll briefly for contextWithClock's fakeTimer registration before advancing grace period.
	if !clk.WaitForTimer(time.Second) {
		t.Fatal("grace timer was not armed on fakeClock")
	}
	clk.Advance(gracePeriod)

	select {
	case id := <-settledCh:
		if id != runForce {
			t.Fatalf("settled id = %s, want %s", id, runForce)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for forced watchdog escalation")
	}

	st, err = mgr.GetStatus(ctx, runForce)
	if err != nil {
		t.Fatalf("GetStatus error: %v", err)
	}
	if st.Record.Status != registry.StatusFailed {
		t.Fatalf("status after forced escalation = %s, want FAILED", st.Record.Status)
	}
	if got, want := strings.Join(adapter.Events(runForce), ","), "start,graceful_stop,force_terminate"; got != want {
		t.Fatalf("events = %q, want %q", got, want)
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShutdown()
	if err := wd.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Watchdog.Shutdown error: %v", err)
	}
	if err := wd.ScanOnce(ctx); !errors.Is(err, ErrWatchdogStopped) {
		t.Fatalf("ScanOnce after Shutdown error = %v, want %v", err, ErrWatchdogStopped)
	}
}

func TestWatchdogConcurrentSignalsRepeatedNotificationsAndLateSuccess(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()

	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(time.Second))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}
	wd, err := NewWatchdog(mgr, WatchdogConfig{MaxDuration: 10 * time.Second, MaxWorkers: 2}, WithWatchdogClock(clk))
	if err != nil {
		t.Fatalf("NewWatchdog error: %v", err)
	}

	ctx := context.Background()
	const runID = "run-concurrent-wd-01"
	inGrace := make(chan struct{})
	releaseGrace := make(chan struct{})
	adapter.SetRunBehavior(runID, MockRunBehavior{
		GracefulStopHook: func(ctx context.Context, id string) {
			close(inGrace)
			<-releaseGrace
		},
	})

	if _, err := mgr.CreateRun(ctx, runID); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: runID}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}

	// Start a goroutine waiting in CompleteRun BEFORE timeout completes, and verify a
	// late EmitSuccess response arriving AFTER timeout cannot mark STOPPED.
	completeErrCh := make(chan error, 1)
	go func() {
		_, cErr := mgr.CompleteRun(ctx, runID)
		completeErrCh <- cErr
	}()
	// Wait until WaitResult has been entered before emitting timeout.
	for adapter.WaitCalls(runID) == 0 {
		time.Sleep(time.Millisecond)
	}

	clk.Advance(11 * time.Second)
	const contenders = 16
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if nErr := wd.NotifyTimeout(ctx, runID, "deadline reached"); nErr != nil {
			t.Errorf("NotifyTimeout #0 error: %v", nErr)
		}
	}()
	<-inGrace

	for i := 1; i < contenders; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if nErr := wd.NotifyTimeout(ctx, runID, "duplicate timeout signal"); nErr != nil {
				t.Errorf("concurrent NotifyTimeout error: %v", nErr)
			}
			if sErr := wd.ScanOnce(ctx); sErr != nil {
				t.Errorf("concurrent ScanOnce error: %v", sErr)
			}
		}()
	}
	time.Sleep(10 * time.Millisecond)

	// Deliver late adapter success response before releasing termination: must be rejected!
	adapter.EmitSuccess(runID, "late-success")
	close(releaseGrace)
	wg.Wait()

	lateErr := <-completeErrCh
	if !errors.Is(lateErr, ErrLateSuccessRejected) {
		t.Fatalf("late CompleteRun error = %v, want %v", lateErr, ErrLateSuccessRejected)
	}

	// Repeat timeout notifications after completion must remain no-ops.
	for i := 0; i < 3; i++ {
		if err := wd.NotifyTimeout(ctx, runID, "extra repeat"); err != nil {
			t.Fatalf("repeated NotifyTimeout #%d error: %v", i, err)
		}
	}
	if calls := adapter.GracefulStopCalls(runID); calls != 1 {
		t.Fatalf("GracefulStopCalls = %d, want exactly 1", calls)
	}

	finalRec, err := store.Get(runID)
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if finalRec.Status != registry.StatusFailed {
		t.Fatalf("final status after late success race = %s, want FAILED", finalRec.Status)
	}
}

func TestWatchdogBoundedWorkersAndShutdownWhileMonitoring(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()

	const maxWorkers = 2
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(time.Second))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}
	wd, err := NewWatchdog(mgr, WatchdogConfig{
		MaxDuration:  5 * time.Second,
		PollInterval: 5 * time.Second,
		MaxWorkers:   maxWorkers,
	}, WithWatchdogClock(clk))
	if err != nil {
		t.Fatalf("NewWatchdog error: %v", err)
	}

	var activeWorkers atomic.Int32
	var maxObserved atomic.Int32
	gate := make(chan struct{})
	twoEntered := make(chan struct{})

	const runCount = 8
	ctx := context.Background()
	for i := 0; i < runCount; i++ {
		id := "run-bounded-" + string(rune('a'+i))
		adapter.SetRunBehavior(id, MockRunBehavior{
			GracefulStopHook: func(ctx context.Context, rID string) {
				cur := activeWorkers.Add(1)
				for {
					prev := maxObserved.Load()
					if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur == maxWorkers {
					select {
					case twoEntered <- struct{}{}:
					default:
					}
				}
				<-gate
				activeWorkers.Add(-1)
			},
		})
		if _, err := mgr.CreateRun(ctx, id); err != nil {
			t.Fatalf("CreateRun(%s) error: %v", id, err)
		}
		if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: id}); err != nil {
			t.Fatalf("StartRun(%s) error: %v", id, err)
		}
	}

	if err := wd.Start(ctx); err != nil {
		t.Fatalf("Start error: %v", err)
	}
	if !clk.WaitForTimer(time.Second) {
		t.Fatal("expected watchdog timer registration")
	}
	clk.Advance(5 * time.Second)
	<-twoEntered

	// Release workers, then shut down while monitoring/finishing remaining batch.
	close(gate)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := wd.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown error: %v", err)
	}

	if peak := maxObserved.Load(); peak > maxWorkers {
		t.Fatalf("max concurrent watchdog workers = %d, exceeded MaxWorkers = %d", peak, maxWorkers)
	}
	if err := wd.Start(ctx); !errors.Is(err, ErrWatchdogStopped) {
		t.Fatalf("Start after Shutdown error = %v, want %v", err, ErrWatchdogStopped)
	}
}

func TestManagerRecoveryPreserveAmbiguousAndPropagateErrors(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()

	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithGracePeriod(time.Second))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}

	t0 := clk.Now().UTC()
	store.seedRecord(registry.RunRecord{RunID: "run-active-01", Status: registry.StatusRunning, CreatedAt: t0, UpdatedAt: t0})
	store.seedRecord(registry.RunRecord{RunID: "run-stopping-01", Status: registry.StatusStopping, CreatedAt: t0, UpdatedAt: t0})
	store.seedRecord(registry.RunRecord{RunID: "run-cleaned-01", Status: registry.StatusCleaned, CreatedAt: t0, UpdatedAt: t0})
	store.seedRecord(registry.RunRecord{
		RunID:     "run-quarantined-01",
		Status:    registry.StatusQuarantined,
		CreatedAt: t0,
		UpdatedAt: t0,
		Recovery: &registry.RecoveryInfo{
			Reason:        "ambiguous symlink mount",
			QuarantineDir: ".quarantine/q-existing",
			RecordedAt:    t0,
		},
	})
	store.recover = registry.RecoveryReport{
		TempFiles: []registry.TempFileFinding{{
			Name:   ".registry-crash.tmp",
			Status: registry.TempPreservedAmbiguous,
			Reason: "uncommitted quarantine snapshot",
		}},
		PreservedTempFiles: []string{".registry-crash.tmp"},
	}

	cleaner.results["run-stopping-01"] = cleanup.CleanupResult{
		RunID:   "run-stopping-01",
		Outcome: cleanup.OutcomeQuarantined,
		Quarantine: &cleanup.QuarantineRecord{
			QuarantineID:           "q-stopping-01",
			RunID:                  "run-stopping-01",
			Reason:                 "unexpected nested symlink",
			QuarantinedRelativeDir: ".quarantine/q-stopping-01",
		},
	}

	ctx := context.Background()
	clk.Advance(time.Second)
	sum, err := mgr.RecoverAbandoned(ctx)
	if err != nil {
		t.Fatalf("RecoverAbandoned #1 error: %v", err)
	}
	if sum.AbandonedRuns != 2 || sum.CleanedRuns != 1 || sum.QuarantinedRuns != 1 || sum.PreservedRuns != 1 {
		t.Fatalf("unexpected recovery summary counts: %+v", sum)
	}
	if len(sum.RegistryReport.PreservedTempFiles) != 1 || sum.RegistryReport.PreservedTempFiles[0] != ".registry-crash.tmp" {
		t.Fatalf("expected preserved temp snapshot reported, got %+v", sum.RegistryReport)
	}

	// Unfinished runs must never become STOPPED.
	r1, _ := store.Get("run-active-01")
	if r1.Status != registry.StatusCleaned || !strings.Contains(r1.Error, "abandoned") {
		t.Fatalf("unexpected run-active-01 record: %+v", r1)
	}
	r2, _ := store.Get("run-stopping-01")
	if r2.Status != registry.StatusQuarantined || r2.Recovery == nil || r2.Recovery.QuarantineDir != ".quarantine/q-stopping-01" {
		t.Fatalf("unexpected run-stopping-01 record: %+v", r2)
	}
	r3, _ := store.Get("run-quarantined-01")
	if r3.Status != registry.StatusQuarantined || r3.Recovery.QuarantineDir != ".quarantine/q-existing" {
		t.Fatalf("run-quarantined-01 was modified: %+v", r3)
	}

	// Repeat recovery must be idempotent and never clean any run twice.
	clk.Advance(time.Second)
	sum2, err := mgr.RecoverAbandoned(ctx)
	if err != nil {
		t.Fatalf("RecoverAbandoned #2 error: %v", err)
	}
	if sum2.AbandonedRuns != 0 || cleaner.Calls("run-active-01") != 1 || cleaner.Calls("run-stopping-01") != 1 ||
		cleaner.Calls("run-cleaned-01") != 0 || cleaner.Calls("run-quarantined-01") != 0 {
		t.Fatalf("duplicate cleanup occurred on repeat recovery: %+v calls=%v", sum2, cleaner.callsByRun)
	}

	// Registry failure must propagate without silent data loss.
	store.recoverErr = errors.New("corrupt registry disk I/O")
	if _, err := mgr.RecoverAbandoned(ctx); err == nil || !strings.Contains(err.Error(), "corrupt registry disk I/O") {
		t.Fatalf("expected registry recovery error propagation, got %v", err)
	}
}

func TestEdgeCasesExplicitSuccessValidationAndRecoveryPolicies(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC))
	store := newMemRegistry(clk)
	cleaner := newSpyCleaner(nil)
	adapter := NewMockAdapter()

	if _, err := NewWatchdog(nil, WatchdogConfig{MaxDuration: time.Second}); !errors.Is(err, ErrNilDependency) {
		t.Fatalf("NewWatchdog(nil) error = %v, want %v", err, ErrNilDependency)
	}

	// Preserve-without-cleanup recovery mode + error propagation from List/Reconcile/CleanRun.
	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk), WithCleanRecoveredRuns(false))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}
	wd, err := NewWatchdog(mgr, WatchdogConfig{MaxDuration: 5 * time.Second}, WithWatchdogClock(clk))
	if err != nil {
		t.Fatalf("NewWatchdog error: %v", err)
	}

	ctx := context.Background()

	// Test Succeeded=true with non-empty Error is rejected cleanly.
	const warnRun = "run-warn-not-success"
	if _, err := mgr.CreateRun(ctx, warnRun); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: warnRun}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	adapter.EmitResult(warnRun, ExecutionResult{
		RunID:     warnRun,
		Succeeded: true,
		Error:     "warning treated as failure",
	}, nil)
	clk.Advance(time.Second)
	rec, err := mgr.CompleteRun(ctx, warnRun)
	if !errors.Is(err, ErrExecutionNotSucceeded) {
		t.Fatalf("CompleteRun with Error string expected ErrExecutionNotSucceeded, got %v", err)
	}
	if rec.Status != registry.StatusFailed {
		t.Fatalf("status = %s, want FAILED", rec.Status)
	}

	// Completed STOPPED run must remain STOPPED even if watchdog scans past deadline.
	const okRun = "run-ok-before-deadline"
	if _, err := mgr.CreateRun(ctx, okRun); err != nil {
		t.Fatalf("CreateRun okRun error: %v", err)
	}
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: okRun}); err != nil {
		t.Fatalf("StartRun okRun error: %v", err)
	}
	if wd.TrackedCount() != 1 {
		t.Fatalf("TrackedCount after StartRun = %d, want 1", wd.TrackedCount())
	}
	adapter.EmitSuccess(okRun, "PONG:"+okRun)
	clk.Advance(time.Second)
	if _, err := mgr.CompleteRun(ctx, okRun); err != nil {
		t.Fatalf("CompleteRun okRun error: %v", err)
	}
	if wd.TrackedCount() != 0 {
		t.Fatalf("TrackedCount after CompleteRun = %d, want 0", wd.TrackedCount())
	}
	clk.Advance(10 * time.Second)
	if err := wd.ScanOnce(ctx); err != nil {
		t.Fatalf("ScanOnce after completion error: %v", err)
	}
	okRec, _ := store.Get(okRun)
	if okRec.Status != registry.StatusStopped {
		t.Fatalf("completed run mutated by watchdog: %+v", okRec)
	}

	// WithCleanRecoveredRuns(false) marks abandoned runs FAILED with RecoveryInfo without deleting dirs.
	const abandonNoClean = "run-abandon-noclean"
	if _, err := mgr.CreateRun(ctx, abandonNoClean); err != nil {
		t.Fatalf("CreateRun abandon error: %v", err)
	}
	clk.Advance(time.Second)
	sum, err := mgr.RecoverAbandoned(ctx)
	if err != nil {
		t.Fatalf("RecoverAbandoned no-clean error: %v", err)
	}
	if sum.AbandonedRuns != 1 || sum.PreservedRuns != 3 || cleaner.Calls(abandonNoClean) != 0 {
		t.Fatalf("unexpected no-clean recovery summary: %+v calls=%d", sum, cleaner.Calls(abandonNoClean))
	}
	abRec, _ := store.Get(abandonNoClean)
	if abRec.Status != registry.StatusFailed || abRec.Recovery == nil {
		t.Fatalf("expected FAILED with RecoveryInfo preserved, got %+v", abRec)
	}

	// Quarantine reconcile and registry list errors must propagate explicitly.
	cleaner.reconcileErr = errors.New("quarantine lock lost")
	if _, err := mgr.RecoverAbandoned(ctx); err == nil || !strings.Contains(err.Error(), "quarantine lock lost") {
		t.Fatalf("expected quarantine reconcile error propagation, got %v", err)
	}
	cleaner.reconcileErr = nil

	store.listErr = errors.New("registry read failure")
	if _, err := mgr.RecoverAbandoned(ctx); err == nil || !strings.Contains(err.Error(), "registry read failure") {
		t.Fatalf("expected registry list error propagation, got %v", err)
	}
	store.listErr = nil
}
