package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// MockRunBehavior customizes how MockAdapter handles a single runID for deterministic testing.
type MockRunBehavior struct {
	// StartErr causes Start to fail immediately with StartErr.
	StartErr error
	// StartHook runs inside Start before completion checks, allowing tests to synchronize mid-start.
	StartHook func(ctx context.Context, cfg ExecutionConfig)
	// AutoResult immediately settles WaitResult after Start if non-nil (and AutoError is nil).
	AutoResult *ExecutionResult
	// AutoError immediately fails WaitResult after Start if non-nil.
	AutoError error
	// GracefulStopErr causes RequestGracefulStop to return this error.
	GracefulStopErr error
	// HangGracefulStop keeps WaitResult blocked after RequestGracefulStop returns,
	// allowing tests to exercise grace-period expiration and ForceTerminate escalation.
	HangGracefulStop bool
	// GracefulStopHook executes when RequestGracefulStop is invoked.
	GracefulStopHook func(ctx context.Context, runID string)
	// ForceTerminateErr causes ForceTerminate to return this error.
	ForceTerminateErr error
	// KeepRunningOnForceFailure skips settling WaitResult when ForceTerminate returns an error.
	KeepRunningOnForceFailure bool
	// ForceTerminateHook executes when ForceTerminate is invoked.
	ForceTerminateHook func(ctx context.Context, runID string)
}

type mockRunState struct {
	started          bool
	behavior         MockRunBehavior
	done             chan struct{}
	hasResult        bool
	result           ExecutionResult
	resultErr        error
	startCalls       int
	gracefulCalls    int
	forceCalls       int
	waitCalls        int
	startedConfigs   []ExecutionConfig
	recordedSequence []string
}

// MockOption configures optional MockAdapter defaults.
type MockOption func(*MockAdapter)

// WithAutoSuccess causes MockAdapter to settle WaitResult with an explicit success
// result immediately upon Start unless overridden by SetRunBehavior.
func WithAutoSuccess() MockOption {
	return func(m *MockAdapter) {
		m.defaultAutoSuccess = true
	}
}

// MockAdapter is a strictly in-memory ExecutionAdapter used for Milestone 3 tests.
// It never spawns processes, boots VMs, executes JavaScript, or invokes shell commands.
type MockAdapter struct {
	mu                 sync.Mutex
	defaultAutoSuccess bool
	runs               map[string]*mockRunState
}

// NewMockAdapter creates an in-memory MockAdapter.
func NewMockAdapter(opts ...MockOption) *MockAdapter {
	m := &MockAdapter{
		runs: make(map[string]*mockRunState),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *MockAdapter) ensureRunLocked(runID string) *mockRunState {
	st, ok := m.runs[runID]
	if !ok {
		st = &mockRunState{
			done: make(chan struct{}),
		}
		m.runs[runID] = st
	}
	return st
}

// SetRunBehavior configures deterministic behavior for runID prior to or during a test.
func (m *MockAdapter) SetRunBehavior(runID string, behavior MockRunBehavior) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.ensureRunLocked(runID)
	st.behavior = behavior
}

// EmitResult deterministically resolves WaitResult for runID.
func (m *MockAdapter) EmitResult(runID string, res ExecutionResult, err error) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.ensureRunLocked(runID)
	if st.hasResult {
		return false
	}
	if res.RunID == "" {
		res.RunID = runID
	}
	st.hasResult = true
	st.result = res
	st.resultErr = err
	close(st.done)
	return true
}

// EmitSuccess settles runID with an explicit success ExecutionResult.
func (m *MockAdapter) EmitSuccess(runID, output string) bool {
	return m.EmitResult(runID, ExecutionResult{
		RunID:              runID,
		Succeeded:          true,
		BootMarkerObserved: true,
		HealthCheckOK:      true,
		ExitCode:           0,
		Output:             output,
	}, nil)
}

// EmitFailure settles runID with an explicit failure ExecutionResult.
func (m *MockAdapter) EmitFailure(runID, errMsg string, err error) bool {
	return m.EmitResult(runID, ExecutionResult{
		RunID:     runID,
		Succeeded: false,
		ExitCode:  1,
		Error:     errMsg,
	}, err)
}

func cloneExecutionConfig(cfg ExecutionConfig) ExecutionConfig {
	out := cfg
	if len(cfg.Metadata) > 0 {
		out.Metadata = make(map[string]string, len(cfg.Metadata))
		for k, v := range cfg.Metadata {
			out.Metadata[k] = v
		}
	}
	if len(cfg.Secrets) > 0 {
		out.Secrets = append([]string(nil), cfg.Secrets...)
	}
	return out
}

// Start records configuration and applies any deterministic StartHook / AutoResult.
func (m *MockAdapter) Start(ctx context.Context, cfg ExecutionConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	st := m.ensureRunLocked(cfg.RunID)
	st.startCalls++
	st.recordedSequence = append(st.recordedSequence, "start")
	st.startedConfigs = append(st.startedConfigs, cloneExecutionConfig(cfg))
	behavior := st.behavior
	autoSuccess := m.defaultAutoSuccess
	m.mu.Unlock()

	if behavior.StartHook != nil {
		behavior.StartHook(ctx, cloneExecutionConfig(cfg))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if behavior.StartErr != nil {
		return behavior.StartErr
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	st = m.ensureRunLocked(cfg.RunID)
	st.started = true
	if !st.hasResult {
		if behavior.AutoError != nil || behavior.AutoResult != nil {
			if behavior.AutoResult != nil {
				res := *behavior.AutoResult
				if res.RunID == "" {
					res.RunID = cfg.RunID
				}
				st.result = res
			} else {
				st.result = ExecutionResult{RunID: cfg.RunID, Succeeded: false, Error: behavior.AutoError.Error()}
			}
			st.resultErr = behavior.AutoError
			st.hasResult = true
			close(st.done)
		} else if autoSuccess {
			st.result = ExecutionResult{
				RunID:              cfg.RunID,
				Succeeded:          true,
				BootMarkerObserved: true,
				HealthCheckOK:      true,
				ExitCode:           0,
			}
			st.hasResult = true
			close(st.done)
		}
	}
	return nil
}

// RequestGracefulStop invokes optional test hooks and marks the mock run stopped unless HangGracefulStop is set.
func (m *MockAdapter) RequestGracefulStop(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	st := m.ensureRunLocked(runID)
	st.gracefulCalls++
	st.recordedSequence = append(st.recordedSequence, "graceful_stop")
	behavior := st.behavior
	m.mu.Unlock()

	if behavior.GracefulStopHook != nil {
		behavior.GracefulStopHook(ctx, runID)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if behavior.GracefulStopErr != nil {
		return behavior.GracefulStopErr
	}

	if !behavior.HangGracefulStop {
		m.mu.Lock()
		st = m.ensureRunLocked(runID)
		if !st.hasResult {
			st.hasResult = true
			st.result = ExecutionResult{
				RunID:     runID,
				Succeeded: false,
				ExitCode:  143,
				Error:     "terminated gracefully",
			}
			close(st.done)
		}
		m.mu.Unlock()
	}
	return nil
}

// ForceTerminate forces the mock execution to conclude cleanly or return a configured failure.
func (m *MockAdapter) ForceTerminate(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	st := m.ensureRunLocked(runID)
	st.forceCalls++
	st.recordedSequence = append(st.recordedSequence, "force_terminate")
	behavior := st.behavior
	m.mu.Unlock()

	if behavior.ForceTerminateHook != nil {
		behavior.ForceTerminateHook(ctx, runID)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if behavior.ForceTerminateErr != nil {
		if !behavior.KeepRunningOnForceFailure {
			m.EmitResult(runID, ExecutionResult{
				RunID:     runID,
				Succeeded: false,
				ExitCode:  137,
				Error:     behavior.ForceTerminateErr.Error(),
			}, behavior.ForceTerminateErr)
		}
		return behavior.ForceTerminateErr
	}

	m.mu.Lock()
	st = m.ensureRunLocked(runID)
	if !st.hasResult {
		st.hasResult = true
		st.result = ExecutionResult{
			RunID:     runID,
			Succeeded: false,
			ExitCode:  137,
			Error:     "forcibly terminated",
		}
		close(st.done)
	}
	m.mu.Unlock()
	return nil
}

// WaitResult waits deterministically until runID settles or ctx completes.
func (m *MockAdapter) WaitResult(ctx context.Context, runID string) (ExecutionResult, error) {
	m.mu.Lock()
	st, ok := m.runs[runID]
	if !ok {
		m.mu.Unlock()
		return ExecutionResult{}, fmt.Errorf("%w: execution %q was never started", ErrExecutionNotSucceeded, runID)
	}
	st.waitCalls++
	done := st.done
	m.mu.Unlock()

	select {
	case <-done:
		m.mu.Lock()
		res := st.result
		resErr := st.resultErr
		m.mu.Unlock()
		return res, resErr
	case <-ctx.Done():
		err := context.Cause(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			err = ctx.Err()
		}
		return ExecutionResult{}, err
	}
}

// StartCalls returns how many times Start was called for runID.
func (m *MockAdapter) StartCalls(runID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.runs[runID]; ok {
		return st.startCalls
	}
	return 0
}

// GracefulStopCalls returns how many times RequestGracefulStop was called for runID.
func (m *MockAdapter) GracefulStopCalls(runID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.runs[runID]; ok {
		return st.gracefulCalls
	}
	return 0
}

// ForceTerminateCalls returns how many times ForceTerminate was called for runID.
func (m *MockAdapter) ForceTerminateCalls(runID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.runs[runID]; ok {
		return st.forceCalls
	}
	return 0
}

// WaitCalls returns how many times WaitResult was called for runID.
func (m *MockAdapter) WaitCalls(runID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.runs[runID]; ok {
		return st.waitCalls
	}
	return 0
}

// Events returns a copy of the ordered adapter call sequence recorded for runID.
func (m *MockAdapter) Events(runID string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.runs[runID]
	if !ok {
		return nil
	}
	return append([]string(nil), st.recordedSequence...)
}

// StartedConfigs returns copies of every ExecutionConfig passed to Start for runID.
func (m *MockAdapter) StartedConfigs(runID string) []ExecutionConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.runs[runID]
	if !ok {
		return nil
	}
	out := make([]ExecutionConfig, len(st.startedConfigs))
	for i, cfg := range st.startedConfigs {
		out[i] = cloneExecutionConfig(cfg)
	}
	return out
}
