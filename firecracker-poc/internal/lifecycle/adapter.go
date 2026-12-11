package lifecycle

import (
	"context"
	"strings"
)

// TerminationMode identifies how an execution was stopped.
type TerminationMode string

const (
	TerminationGraceful TerminationMode = "GRACEFUL"
	TerminationForced   TerminationMode = "FORCED"
)

// ExecutionConfig carries non-privileged run configuration passed to an
// ExecutionAdapter when starting a sandbox run.
type ExecutionConfig struct {
	RunID         string
	HealthMessage string
	Metadata      map[string]string
	Secrets       []string
}

// ExecutionResult captures the outcome explicitly reported by an ExecutionAdapter.
// A run is treated as successful only when Succeeded is true and Error is empty.
type ExecutionResult struct {
	RunID              string
	Succeeded          bool
	BootMarkerObserved bool
	HealthCheckOK      bool
	ExitCode           int
	Output             string
	Error              string
}

// IsExplicitSuccess reports whether the adapter explicitly confirmed successful
// execution without an error message.
func (r ExecutionResult) IsExplicitSuccess() bool {
	return r.Succeeded && strings.TrimSpace(r.Error) == ""
}

// ExecutionAdapter abstracts the underlying microVM/sandbox execution runtime.
//
// In a future Firecracker milestone, a Firecracker adapter will satisfy these
// four operations by coordinating the Jailer launch, vsock health check, bounded
// shutdown signal, and cgroup-scoped forced termination while remaining decoupled
// from Manager and Watchdog orchestration logic.
type ExecutionAdapter interface {
	// Start prepares and begins execution for cfg.RunID.
	Start(ctx context.Context, cfg ExecutionConfig) error
	// RequestGracefulStop requests cooperative, bounded termination of runID.
	RequestGracefulStop(ctx context.Context, runID string) error
	// ForceTerminate immediately terminates runID after graceful stop failure or expiry.
	ForceTerminate(ctx context.Context, runID string) error
	// WaitResult waits until runID produces a final execution result or ctx expires.
	WaitResult(ctx context.Context, runID string) (ExecutionResult, error)
}
