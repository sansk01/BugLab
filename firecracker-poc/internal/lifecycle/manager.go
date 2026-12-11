package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"buglab/firecracker-poc/internal/cleanup"
	"buglab/firecracker-poc/internal/registry"
	"buglab/firecracker-poc/internal/safety"
)

const (
	// DefaultMaxDuration is the default maximum active run duration enforced by the watchdog.
	DefaultMaxDuration = 30 * time.Second
	// DefaultGracePeriod is the default graceful-termination deadline before forced termination.
	DefaultGracePeriod = 5 * time.Second

	cancelledPrefix = "cancelled: "
	timedOutPrefix  = "timed out: "
)

// RunRegistry captures the subset of internal/registry.Store required by Manager.
// Using this interface keeps persisted registry locking and validation unchanged
// while allowing fault-injection testing.
type RunRegistry interface {
	Create(runID string) (registry.RunRecord, error)
	Get(runID string) (registry.RunRecord, error)
	List() ([]registry.RunRecord, error)
	Update(runID string, req registry.UpdateRequest) (registry.RunRecord, error)
	InspectTempFiles() ([]registry.TempFileFinding, error)
	Recover() (registry.RecoveryReport, error)
}

// RunCleaner captures the subset of internal/cleanup.Cleaner required by Manager.
type RunCleaner interface {
	CleanRun(runID string) (cleanup.CleanupResult, error)
	ListQuarantined() ([]cleanup.QuarantineRecord, error)
	ReconcileQuarantine() (cleanup.ReconcileReport, error)
}

type runTracker interface {
	TrackRun(runID string, startedAt time.Time)
	UntrackRun(runID string)
}

type activeExecution struct {
	mu                  sync.Mutex
	timedOut            bool
	cancelRequested     bool
	starting            bool
	running             bool
	failed              bool
	terminationInFlight bool
	termDone            chan struct{}
	lastTermErr         error
	startedAt           time.Time
	deadline            time.Time
	secrets             []string
}

// ManagerOption configures optional Manager behavior.
type ManagerOption func(*Manager)

// WithClock overrides the clock used by Manager for deadlines and recovery timestamps.
func WithClock(clk Clock) ManagerOption {
	return func(m *Manager) {
		if clk != nil {
			m.clock = clk
		}
	}
}

// WithGracePeriod sets the default grace window waited during cancellation or timeout
// before escalating to ForceTerminate.
func WithGracePeriod(d time.Duration) ManagerOption {
	return func(m *Manager) {
		if d <= 0 {
			m.configErr = fmt.Errorf("%w: grace period must be positive", ErrInvalidConfig)
			return
		}
		m.gracePeriod = d
	}
}

// WithDefaultMaxDuration sets the default deadline duration registered with any attached Watchdog.
func WithDefaultMaxDuration(d time.Duration) ManagerOption {
	return func(m *Manager) {
		if d <= 0 {
			m.configErr = fmt.Errorf("%w: max duration must be positive", ErrInvalidConfig)
			return
		}
		m.defaultMaxDuration = d
	}
}

// WithSecrets configures default sensitive strings redacted from persisted error summaries.
func WithSecrets(secrets ...string) ManagerOption {
	return func(m *Manager) {
		if len(secrets) > 0 {
			m.baseSecrets = append(m.baseSecrets, secrets...)
		}
	}
}

// WithCleanRecoveredRuns controls whether RecoverAbandoned automatically initiates
// idempotent cleanup on reconciled unfinished runs (default true).
func WithCleanRecoveredRuns(clean bool) ManagerOption {
	return func(m *Manager) {
		m.cleanRecoveredRuns = clean
	}
}

// CleanupSummary describes the outcome of InitiateCleanup.
type CleanupSummary struct {
	RunID              string
	AlreadyCleaned     bool
	AlreadyQuarantined bool
	Result             cleanup.CleanupResult
	Record             registry.RunRecord
}

// RunStatus combines persisted registry state with transient in-process orchestration metadata.
// Record remains the authoritative source of truth.
type RunStatus struct {
	Record           registry.RunRecord
	ActiveInProcess  bool
	TimedOut         bool
	CancelRequested  bool
	Deadline         time.Time
	StartedInProcess time.Time
}

// Manager coordinates sandbox run creation, startup transitions, completion/failure,
// cancellation, timeout teardown, recovery, and idempotent cleanup using registry
// persistence as the single authoritative state store.
type Manager struct {
	store              RunRegistry
	cleaner            RunCleaner
	adapter            ExecutionAdapter
	clock              Clock
	gracePeriod        time.Duration
	defaultMaxDuration time.Duration
	cleanRecoveredRuns bool
	baseSecrets        []string
	configErr          error

	mu       sync.Mutex
	runLocks map[string]*sync.Mutex
	active   map[string]*activeExecution
	tracker  runTracker
}

// NewManager validates dependencies and creates a Lifecycle Manager.
func NewManager(store RunRegistry, cleaner RunCleaner, adapter ExecutionAdapter, opts ...ManagerOption) (*Manager, error) {
	if store == nil || cleaner == nil || adapter == nil {
		return nil, ErrNilDependency
	}
	m := &Manager{
		store:              store,
		cleaner:            cleaner,
		adapter:            adapter,
		clock:              NewRealClock(),
		gracePeriod:        DefaultGracePeriod,
		defaultMaxDuration: DefaultMaxDuration,
		cleanRecoveredRuns: true,
		runLocks:           make(map[string]*sync.Mutex),
		active:             make(map[string]*activeExecution),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if m.configErr != nil {
		return nil, m.configErr
	}
	return m, nil
}

func (m *Manager) attachTracker(t runTracker) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tracker = t
}

func (m *Manager) getTracker() runTracker {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tracker
}

func (m *Manager) lockRun(runID string) func() {
	m.mu.Lock()
	rmu, ok := m.runLocks[runID]
	if !ok {
		rmu = &sync.Mutex{}
		m.runLocks[runID] = rmu
	}
	m.mu.Unlock()

	rmu.Lock()
	return rmu.Unlock
}

func (m *Manager) getOrCreateExecLocked(runID string) *activeExecution {
	ex, ok := m.active[runID]
	if !ok {
		ex = &activeExecution{}
		m.active[runID] = ex
	}
	return ex
}

func (m *Manager) getExecLocked(runID string) *activeExecution {
	return m.active[runID]
}

func (m *Manager) redactMessage(msg string, runSecrets ...string) string {
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return ""
	}
	all := make([]string, 0, len(m.baseSecrets)+len(runSecrets))
	all = append(all, m.baseSecrets...)
	all = append(all, runSecrets...)
	return safety.NewRedactor(all...).Redact(trimmed)
}

// CreateRun validates runID and persists an initial CREATED record in the registry.
func (m *Manager) CreateRun(ctx context.Context, runID string) (registry.RunRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return registry.RunRecord{}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}

	unlock := m.lockRun(runID)
	defer unlock()

	return m.store.Create(runID)
}

// StartRun transitions runID from CREATED through STAGED and CONFIGURED, starts the execution
// adapter, and persists RUNNING unless a concurrent failure or cancellation intervened.
func (m *Manager) StartRun(ctx context.Context, cfg ExecutionConfig) (registry.RunRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return registry.RunRecord{}, err
	}
	if err := safety.ValidateRunID(cfg.RunID); err != nil {
		return registry.RunRecord{}, err
	}

	unlock := m.lockRun(cfg.RunID)
	rec, err := m.store.Get(cfg.RunID)
	if err != nil {
		unlock()
		return registry.RunRecord{}, err
	}
	if rec.Status != registry.StatusCreated {
		unlock()
		if registry.IsTerminalStatus(rec.Status) {
			return registry.RunRecord{}, fmt.Errorf("%w: run %s cannot start from %s", ErrTerminalState, cfg.RunID, rec.Status)
		}
		return registry.RunRecord{}, fmt.Errorf("%w: run %s must be in %s to start, currently %s", ErrInvalidTransition, cfg.RunID, registry.StatusCreated, rec.Status)
	}

	rec, err = m.store.Update(cfg.RunID, registry.UpdateRequest{Status: registry.StatusStaged})
	if err != nil {
		unlock()
		return registry.RunRecord{}, err
	}
	rec, err = m.store.Update(cfg.RunID, registry.UpdateRequest{Status: registry.StatusConfigured})
	if err != nil {
		unlock()
		return registry.RunRecord{}, err
	}

	if err := ctx.Err(); err != nil {
		reason := m.redactMessage("start cancelled before adapter launch: "+err.Error(), cfg.Secrets...)
		_, persistErr := m.store.Update(cfg.RunID, registry.UpdateRequest{
			Status: registry.StatusFailed,
			Error:  &reason,
		})
		unlock()
		return registry.RunRecord{}, errors.Join(err, persistErr)
	}

	ex := m.getOrCreateExecLocked(cfg.RunID)
	ex.mu.Lock()
	ex.starting = true
	if len(cfg.Secrets) > 0 {
		ex.secrets = append([]string(nil), cfg.Secrets...)
	}
	ex.mu.Unlock()
	unlock()

	startErr := m.adapter.Start(ctx, cfg)

	unlock = m.lockRun(cfg.RunID)
	rec, getErr := m.store.Get(cfg.RunID)

	ex.mu.Lock()
	ex.starting = false
	cancelledOrTimedOut := ex.cancelRequested || ex.timedOut
	runSecrets := append([]string(nil), ex.secrets...)
	ex.mu.Unlock()

	if getErr != nil {
		if startErr == nil {
			// Adapter started, but registry read failed: stop adapter conservatively so it cannot leak.
			unlock()
			stopErr := m.stopAdapterAfterStartRollback(context.WithoutCancel(ctx), cfg.RunID)
			return registry.RunRecord{}, errors.Join(getErr, stopErr)
		}
		unlock()
		return registry.RunRecord{}, errors.Join(startErr, getErr)
	}

	if startErr != nil {
		msg := m.redactMessage("adapter start failed: "+startErr.Error(), runSecrets...)
		if rec.Status == registry.StatusConfigured {
			updated, persistErr := m.store.Update(cfg.RunID, registry.UpdateRequest{
				Status: registry.StatusFailed,
				Error:  &msg,
			})
			unlock()
			return updated, errors.Join(startErr, persistErr)
		}
		unlock()
		return rec, startErr
	}

	if cancelledOrTimedOut || rec.Status != registry.StatusConfigured {
		// Cancellation or timeout happened while adapter.Start was executing.
		// Never promote to RUNNING; clean up any newly started execution safely.
		unlock()
		stopErr := m.stopAdapterAfterStartRollback(context.WithoutCancel(ctx), cfg.RunID)
		return rec, errors.Join(fmt.Errorf("%w: start aborted because run entered %s", ErrLateSuccessRejected, rec.Status), stopErr)
	}

	now := m.clock.Now().UTC()
	rec, err = m.store.Update(cfg.RunID, registry.UpdateRequest{Status: registry.StatusRunning})
	if err != nil {
		unlock()
		stopErr := m.stopAdapterAfterStartRollback(context.WithoutCancel(ctx), cfg.RunID)
		return registry.RunRecord{}, errors.Join(err, stopErr)
	}

	deadline := now.Add(m.defaultMaxDuration)
	ex.mu.Lock()
	ex.running = true
	ex.startedAt = now
	ex.deadline = deadline
	ex.mu.Unlock()
	unlock()

	if tracker := m.getTracker(); tracker != nil {
		tracker.TrackRun(cfg.RunID, now)
	}
	return rec, nil
}

func (m *Manager) stopAdapterAfterStartRollback(ctx context.Context, runID string) error {
	graceCtx, cancel := contextWithClock(ctx, m.clock, m.gracePeriod)
	defer cancel()

	graceErr := m.adapter.RequestGracefulStop(graceCtx, runID)
	if graceErr == nil {
		return nil
	}
	forceCtx, cancelForce := contextWithClock(ctx, m.clock, m.gracePeriod)
	defer cancelForce()
	forceErr := m.adapter.ForceTerminate(forceCtx, runID)
	return errors.Join(graceErr, forceErr)
}

// CompleteRun waits for an explicit adapter result for runID and transitions the run
// to clean STOPPED only if the adapter reports success and no timeout, cancellation, or
// failure intervened. Duplicate calls on an already cleanly stopped run are idempotent.
func (m *Manager) CompleteRun(ctx context.Context, runID string) (registry.RunRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}

	unlock := m.lockRun(runID)
	rec, err := m.store.Get(runID)
	if err != nil {
		unlock()
		return registry.RunRecord{}, err
	}

	ex := m.getExecLocked(runID)
	if preErr, done := m.checkCompletionPreconditionLocked(rec, ex); done {
		unlock()
		return rec, preErr
	}

	if err := ctx.Err(); err != nil {
		unlock()
		return registry.RunRecord{}, err
	}
	unlock()

	res, waitErr := m.adapter.WaitResult(ctx, runID)

	unlock = m.lockRun(runID)
	defer unlock()

	latest, getErr := m.store.Get(runID)
	if getErr != nil {
		return registry.RunRecord{}, errors.Join(getErr, waitErr)
	}

	ex = m.getExecLocked(runID)
	if preErr, done := m.checkCompletionPreconditionLocked(latest, ex); done {
		// Even if adapter just finished with success, timeout/cancellation/failure won first.
		return latest, preErr
	}

	var runSecrets []string
	if ex != nil {
		ex.mu.Lock()
		runSecrets = append([]string(nil), ex.secrets...)
		ex.mu.Unlock()
	}

	if waitErr != nil {
		if ctx.Err() != nil && errors.Is(waitErr, ctx.Err()) {
			return latest, fmt.Errorf("%w: awaiting result: %v", ErrExecutionNotSucceeded, waitErr)
		}
		errText := waitErr.Error()
		if strings.TrimSpace(res.Error) != "" {
			errText = res.Error + ": " + errText
		}
		redacted := m.redactMessage("execution failed: "+errText, runSecrets...)
		updated, persistErr := m.store.Update(runID, registry.UpdateRequest{
			Status: registry.StatusFailed,
			Error:  &redacted,
		})
		if ex != nil {
			ex.mu.Lock()
			ex.running = false
			ex.failed = true
			ex.mu.Unlock()
		}
		if tracker := m.getTracker(); tracker != nil {
			tracker.UntrackRun(runID)
		}
		return updated, errors.Join(fmt.Errorf("%w: %v", ErrExecutionNotSucceeded, waitErr), persistErr)
	}

	if !res.IsExplicitSuccess() {
		reason := res.Error
		if strings.TrimSpace(reason) == "" {
			reason = fmt.Sprintf("adapter reported unsuccessful completion (exitCode=%d)", res.ExitCode)
		}
		redacted := m.redactMessage(reason, runSecrets...)
		updated, persistErr := m.store.Update(runID, registry.UpdateRequest{
			Status: registry.StatusFailed,
			Error:  &redacted,
		})
		if ex != nil {
			ex.mu.Lock()
			ex.running = false
			ex.failed = true
			ex.mu.Unlock()
		}
		if tracker := m.getTracker(); tracker != nil {
			tracker.UntrackRun(runID)
		}
		return updated, errors.Join(fmt.Errorf("%w: %s", ErrExecutionNotSucceeded, redacted), persistErr)
	}

	updated, err := m.store.Update(runID, registry.UpdateRequest{
		Status:     registry.StatusStopped,
		ClearError: true,
	})
	if err != nil {
		return registry.RunRecord{}, err
	}

	if ex != nil {
		ex.mu.Lock()
		ex.running = false
		ex.mu.Unlock()
	}
	if tracker := m.getTracker(); tracker != nil {
		tracker.UntrackRun(runID)
	}
	return updated, nil
}

func (m *Manager) checkCompletionPreconditionLocked(rec registry.RunRecord, ex *activeExecution) (error, bool) {
	if registry.IsTerminalStatus(rec.Status) {
		return fmt.Errorf("%w: run %s is terminal (%s)", ErrTerminalState, rec.RunID, rec.Status), true
	}

	timedOut := false
	cancelReq := false
	failedInMem := false
	if ex != nil {
		ex.mu.Lock()
		timedOut = ex.timedOut
		cancelReq = ex.cancelRequested
		failedInMem = ex.failed
		ex.mu.Unlock()
	}

	switch rec.Status {
	case registry.StatusStopped:
		if rec.Error == "" && !timedOut && !cancelReq && !failedInMem {
			// Idempotent clean duplicate completion: returns stored state without modifying registry.
			return nil, true
		}
		return fmt.Errorf("%w: run %s stopped due to cancellation/failure (%s)", ErrLateSuccessRejected, rec.RunID, rec.Error), true
	case registry.StatusFailed:
		return fmt.Errorf("%w: run %s already failed (%s)", ErrLateSuccessRejected, rec.RunID, rec.Error), true
	case registry.StatusQuarantined:
		return fmt.Errorf("%w: run %s is quarantined", ErrLateSuccessRejected, rec.RunID), true
	case registry.StatusStopping:
		return fmt.Errorf("%w: run %s is already stopping", ErrLateSuccessRejected, rec.RunID), true
	case registry.StatusRunning:
		if timedOut || cancelReq || failedInMem {
			return fmt.Errorf("%w: run %s cancellation or timeout already recorded", ErrLateSuccessRejected, rec.RunID), true
		}
		return nil, false
	default:
		return fmt.Errorf("%w: cannot complete run %s from status %s", ErrInvalidTransition, rec.RunID, rec.Status), true
	}
}

// FailRun transitions a non-terminal run to StatusFailed with a redacted failure reason.
// Repeating FailRun when already failed is idempotent and preserves the first recorded failure.
func (m *Manager) FailRun(ctx context.Context, runID, reason string) (registry.RunRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return registry.RunRecord{}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}

	unlock := m.lockRun(runID)
	defer unlock()

	rec, err := m.store.Get(runID)
	if err != nil {
		return registry.RunRecord{}, err
	}
	if registry.IsTerminalStatus(rec.Status) {
		return registry.RunRecord{}, fmt.Errorf("%w: run %s is terminal (%s)", ErrTerminalState, runID, rec.Status)
	}
	if rec.Status == registry.StatusFailed {
		return rec, nil
	}
	if !registry.CanTransition(rec.Status, registry.StatusFailed) {
		return registry.RunRecord{}, fmt.Errorf("%w: cannot transition %s -> %s", ErrInvalidTransition, rec.Status, registry.StatusFailed)
	}

	ex := m.getExecLocked(runID)
	var runSecrets []string
	if ex != nil {
		ex.mu.Lock()
		runSecrets = append([]string(nil), ex.secrets...)
		ex.mu.Unlock()
	}
	msg := m.redactMessage(reason, runSecrets...)
	if msg == "" {
		msg = "execution failed"
	}

	updated, err := m.store.Update(runID, registry.UpdateRequest{
		Status: registry.StatusFailed,
		Error:  &msg,
	})
	if err != nil {
		return registry.RunRecord{}, err
	}

	if ex != nil {
		ex.mu.Lock()
		ex.running = false
		ex.failed = true
		ex.mu.Unlock()
	}
	if tracker := m.getTracker(); tracker != nil {
		tracker.UntrackRun(runID)
	}
	return updated, nil
}

// RequestCancellation cancels a run safely and idempotently. Active runs move through
// STOPPING and invoke RequestGracefulStop before escalating to ForceTerminate on expiry/failure.
func (m *Manager) RequestCancellation(ctx context.Context, runID, reason string) (registry.RunRecord, error) {
	return m.terminateRun(ctx, runID, reason, false)
}

// HandleTimeout enforces deadline expiration on runID, invoking RequestGracefulStop first and
// escalating to ForceTerminate if the grace window expires or graceful stop errors. Timed-out
// active runs always persist FAILED so late success cannot reclassify them.
func (m *Manager) HandleTimeout(ctx context.Context, runID, reason string) (registry.RunRecord, error) {
	return m.terminateRun(ctx, runID, reason, true)
}

func (m *Manager) terminateRun(ctx context.Context, runID, reason string, isTimeout bool) (registry.RunRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return registry.RunRecord{}, err
	}

	unlock := m.lockRun(runID)
	rec, err := m.store.Get(runID)
	if err != nil {
		unlock()
		return registry.RunRecord{}, err
	}

	ex := m.getExecLocked(runID)
	var runSecrets []string
	if ex != nil {
		ex.mu.Lock()
		runSecrets = append([]string(nil), ex.secrets...)
		ex.mu.Unlock()
	}

	cleanReason := m.redactMessage(reason, runSecrets...)
	if cleanReason == "" {
		if isTimeout {
			cleanReason = "execution deadline exceeded"
		} else {
			cleanReason = "cancellation requested"
		}
	}
	prefixedReason := cancelledPrefix + cleanReason
	if isTimeout {
		prefixedReason = timedOutPrefix + cleanReason
	}

	if registry.IsTerminalStatus(rec.Status) {
		unlock()
		return registry.RunRecord{}, fmt.Errorf("%w: run %s is terminal (%s)", ErrTerminalState, runID, rec.Status)
	}

	switch rec.Status {
	case registry.StatusQuarantined:
		unlock()
		return registry.RunRecord{}, fmt.Errorf("%w: cannot terminate quarantined run %s", ErrInvalidTransition, runID)

	case registry.StatusStopped:
		if rec.Error == "" {
			unlock()
			return registry.RunRecord{}, fmt.Errorf("%w: run %s already completed", ErrInvalidTransition, runID)
		}
		// Stopped via prior cancellation: duplicate cancellation or timeout is safe and idempotent.
		if strings.HasPrefix(rec.Error, cancelledPrefix) || (ex != nil && ex.isCancelRecorded()) {
			unlock()
			return rec, nil
		}
		unlock()
		return registry.RunRecord{}, fmt.Errorf("%w: run %s already stopped", ErrInvalidTransition, runID)

	case registry.StatusFailed:
		if isTimeout && (strings.HasPrefix(rec.Error, timedOutPrefix) || (ex != nil && ex.isTimedOutRecorded())) {
			unlock()
			return rec, nil
		}
		if !isTimeout && (strings.HasPrefix(rec.Error, cancelledPrefix) || (ex != nil && ex.isCancelRecorded())) {
			unlock()
			return rec, nil
		}
		unlock()
		return registry.RunRecord{}, fmt.Errorf("%w: run %s already failed (%s)", ErrInvalidTransition, runID, rec.Error)

	case registry.StatusCreated, registry.StatusStaged:
		if err := ctx.Err(); err != nil {
			unlock()
			return registry.RunRecord{}, err
		}
		ex = m.getOrCreateExecLocked(runID)
		ex.mu.Lock()
		if isTimeout {
			ex.timedOut = true
		} else {
			ex.cancelRequested = true
		}
		ex.mu.Unlock()
		updated, err := m.store.Update(runID, registry.UpdateRequest{
			Status: registry.StatusFailed,
			Error:  &prefixedReason,
		})
		unlock()
		if err == nil {
			if tracker := m.getTracker(); tracker != nil {
				tracker.UntrackRun(runID)
			}
		}
		return updated, err

	case registry.StatusStopping:
		if ex != nil {
			ex.mu.Lock()
			if ex.terminationInFlight && ex.termDone != nil {
				doneCh := ex.termDone
				if isTimeout {
					ex.timedOut = true
				} else {
					ex.cancelRequested = true
				}
				ex.mu.Unlock()
				unlock()

				select {
				case <-doneCh:
				case <-ctx.Done():
					return registry.RunRecord{}, ctx.Err()
				}
				unlockWait := m.lockRun(runID)
				ex.mu.Lock()
				termErr := ex.lastTermErr
				ex.mu.Unlock()
				latest, gErr := m.store.Get(runID)
				unlockWait()
				return latest, errors.Join(gErr, termErr)
			}
			ex.mu.Unlock()
		}
		// No active terminator in this process (e.g., recovered STOPPING): take ownership safely.
	case registry.StatusConfigured, registry.StatusRunning:
		if err := ctx.Err(); err != nil {
			unlock()
			return registry.RunRecord{}, err
		}
		updated, uErr := m.store.Update(runID, registry.UpdateRequest{
			Status: registry.StatusStopping,
			Error:  &prefixedReason,
		})
		if uErr != nil {
			unlock()
			return registry.RunRecord{}, uErr
		}
		rec = updated
	}

	if err := ctx.Err(); err != nil {
		unlock()
		return rec, err
	}

	ex = m.getOrCreateExecLocked(runID)
	doneCh := make(chan struct{})
	ex.mu.Lock()
	if isTimeout {
		ex.timedOut = true
	} else {
		ex.cancelRequested = true
	}
	ex.terminationInFlight = true
	ex.termDone = doneCh
	ex.lastTermErr = nil
	ex.mu.Unlock()
	unlock()

	mode, termErr := m.executeBoundedStop(ctx, runID)

	unlock = m.lockRun(runID)
	latest, getErr := m.store.Get(runID)
	finalStatus := registry.StatusFailed
	finalErrMsg := prefixedReason

	if isTimeout {
		if termErr != nil {
			finalErrMsg = fmt.Sprintf("%s; termination error (%s): %s", prefixedReason, mode, m.redactMessage(termErr.Error(), runSecrets...))
		} else if mode == TerminationForced {
			finalErrMsg = fmt.Sprintf("%s; forced termination completed", prefixedReason)
		} else {
			finalErrMsg = fmt.Sprintf("%s; stopped gracefully", prefixedReason)
		}
	} else {
		if termErr == nil && mode == TerminationGraceful {
			finalStatus = registry.StatusStopped
		} else if termErr != nil {
			finalErrMsg = fmt.Sprintf("%s; termination error (%s): %s", prefixedReason, mode, m.redactMessage(termErr.Error(), runSecrets...))
		} else {
			finalErrMsg = fmt.Sprintf("%s; forced termination completed", prefixedReason)
		}
	}

	var persistErr error
	updated := latest
	if getErr != nil {
		persistErr = getErr
	} else if !registry.IsTerminalStatus(latest.Status) && registry.CanTransition(latest.Status, finalStatus) {
		updated, persistErr = m.store.Update(runID, registry.UpdateRequest{
			Status: finalStatus,
			Error:  &finalErrMsg,
		})
	} else if latest.Status == finalStatus && latest.Status == registry.StatusFailed {
		updated = latest
	}

	combinedErr := errors.Join(termErr, persistErr)

	ex.mu.Lock()
	ex.running = false
	if finalStatus == registry.StatusFailed || termErr != nil {
		ex.failed = true
	}
	ex.terminationInFlight = false
	ex.lastTermErr = combinedErr
	ex.termDone = nil
	ex.mu.Unlock()
	close(doneCh)
	unlock()

	if tracker := m.getTracker(); tracker != nil {
		tracker.UntrackRun(runID)
	}
	return updated, combinedErr
}

func (ex *activeExecution) isTimedOutRecorded() bool {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	return ex.timedOut
}

func (ex *activeExecution) isCancelRecorded() bool {
	ex.mu.Lock()
	defer ex.mu.Unlock()
	return ex.cancelRequested
}

func (m *Manager) executeBoundedStop(ctx context.Context, runID string) (TerminationMode, error) {
	graceCtx, cancelGrace := contextWithClock(ctx, m.clock, m.gracePeriod)
	graceErr := m.adapter.RequestGracefulStop(graceCtx, runID)
	if graceErr == nil {
		_, waitErr := m.adapter.WaitResult(graceCtx, runID)
		cancelGrace()
		if waitErr == nil {
			return TerminationGraceful, nil
		}
		graceErr = fmt.Errorf("%w: %v", ErrGracefulStopFailed, waitErr)
	} else {
		cancelGrace()
		graceErr = fmt.Errorf("%w: %v", ErrGracefulStopFailed, graceErr)
	}

	if ctx.Err() != nil {
		return TerminationGraceful, errors.Join(graceErr, ctx.Err())
	}

	forceCtx, cancelForce := contextWithClock(ctx, m.clock, m.gracePeriod)
	defer cancelForce()
	if forceErr := m.adapter.ForceTerminate(forceCtx, runID); forceErr != nil {
		return TerminationForced, errors.Join(graceErr, fmt.Errorf("%w: %v", ErrForceTerminateFailed, forceErr))
	}
	return TerminationForced, nil
}

// InitiateCleanup idempotently cleans a settled run's artifacts via internal/cleanup
// and persists either CLEANED or QUARANTINED (with recovery metadata preserved).
// Quarantined, active, and already-cleaned runs never trigger duplicate deletion.
func (m *Manager) InitiateCleanup(ctx context.Context, runID string) (CleanupSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return CleanupSummary{RunID: runID}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return CleanupSummary{RunID: runID}, err
	}

	unlock := m.lockRun(runID)
	defer unlock()

	rec, err := m.store.Get(runID)
	if err != nil {
		return CleanupSummary{RunID: runID}, err
	}

	switch rec.Status {
	case registry.StatusCleaned:
		return CleanupSummary{
			RunID:          runID,
			AlreadyCleaned: true,
			Result:         cleanup.CleanupResult{RunID: runID, Outcome: cleanup.OutcomeCleaned},
			Record:         rec,
		}, nil

	case registry.StatusQuarantined:
		return CleanupSummary{
			RunID:              runID,
			AlreadyQuarantined: true,
			Result:             cleanup.CleanupResult{RunID: runID, Outcome: cleanup.OutcomeQuarantined},
			Record:             rec,
		}, nil

	case registry.StatusRunning, registry.StatusStopping:
		return CleanupSummary{RunID: runID, Record: rec}, fmt.Errorf("%w: run %s is in status %s", ErrRunStillActive, runID, rec.Status)
	}

	cleanRes, cleanErr := m.cleaner.CleanRun(runID)
	if cleanRes.Outcome == cleanup.OutcomeQuarantined {
		reason := "quarantined during cleanup"
		qDir := ""
		if cleanRes.Quarantine != nil {
			if strings.TrimSpace(cleanRes.Quarantine.Reason) != "" {
				reason = cleanRes.Quarantine.Reason
			}
			qDir = cleanRes.Quarantine.QuarantinedRelativeDir
		}
		note := "quarantined pending operator review; automatic deletion inhibited"
		if cleanErr != nil {
			note = m.redactMessage(note + ": " + cleanErr.Error())
		}
		updated, uErr := m.store.Update(runID, registry.UpdateRequest{
			Status: registry.StatusQuarantined,
			Recovery: &registry.RecoveryInfo{
				Reason:        m.redactMessage(reason),
				QuarantineDir: qDir,
				RecordedAt:    m.clock.Now().UTC(),
				OperatorNote:  note,
			},
		})
		if tracker := m.getTracker(); tracker != nil {
			tracker.UntrackRun(runID)
		}
		if uErr != nil {
			return CleanupSummary{RunID: runID, Result: cleanRes, Record: rec}, errors.Join(cleanErr, uErr)
		}
		return CleanupSummary{RunID: runID, Result: cleanRes, Record: updated}, cleanErr
	}

	if cleanErr != nil {
		return CleanupSummary{RunID: runID, Result: cleanRes, Record: rec}, cleanErr
	}

	updated, err := m.store.Update(runID, registry.UpdateRequest{
		Status: registry.StatusCleaned,
	})
	if err != nil {
		return CleanupSummary{RunID: runID, Result: cleanRes, Record: rec}, err
	}
	if tracker := m.getTracker(); tracker != nil {
		tracker.UntrackRun(runID)
	}
	return CleanupSummary{
		RunID:  runID,
		Result: cleanRes,
		Record: updated,
	}, nil
}

// GetStatus returns the authoritative persisted run record alongside transient
// in-process supervision details.
func (m *Manager) GetStatus(ctx context.Context, runID string) (RunStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return RunStatus{}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return RunStatus{}, err
	}

	unlock := m.lockRun(runID)
	defer unlock()

	rec, err := m.store.Get(runID)
	if err != nil {
		return RunStatus{}, err
	}

	status := RunStatus{Record: rec}
	if ex := m.getExecLocked(runID); ex != nil {
		ex.mu.Lock()
		status.ActiveInProcess = ex.starting || ex.running || ex.terminationInFlight
		status.TimedOut = ex.timedOut
		status.CancelRequested = ex.cancelRequested
		status.Deadline = ex.deadline
		status.StartedInProcess = ex.startedAt
		ex.mu.Unlock()
	}
	return status, nil
}

// ListRuns returns all persisted run records from the underlying registry store.
func (m *Manager) ListRuns(ctx context.Context) ([]registry.RunRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return m.store.List()
}
