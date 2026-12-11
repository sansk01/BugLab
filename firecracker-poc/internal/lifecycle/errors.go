package lifecycle

import "errors"

var (
	// ErrNilDependency indicates a required constructor dependency (registry,
	// cleaner, or adapter) was nil.
	ErrNilDependency = errors.New("lifecycle dependency must not be nil")

	// ErrInvalidConfig indicates an invalid lifecycle or watchdog configuration.
	ErrInvalidConfig = errors.New("invalid lifecycle or watchdog configuration")

	// ErrInvalidTransition indicates a requested lifecycle operation is not valid
	// for the run's current state.
	ErrInvalidTransition = errors.New("invalid lifecycle state transition")

	// ErrTerminalState indicates the run is already in an immutable terminal state.
	ErrTerminalState = errors.New("run is in a terminal state")

	// ErrExecutionNotSucceeded indicates completion was attempted without an
	// explicit success report from the execution adapter.
	ErrExecutionNotSucceeded = errors.New("execution adapter did not report success")

	// ErrLateSuccessRejected indicates a late execution success report arrived after
	// timeout, cancellation, failure, quarantine, or cleanup was already locked in.
	ErrLateSuccessRejected = errors.New("late success rejected after run termination or failure")

	// ErrRunStillActive indicates cleanup cannot proceed while a run is active or stopping.
	ErrRunStillActive = errors.New("cannot clean up run while still active or stopping")

	// ErrGracefulStopFailed indicates adapter graceful termination returned an error
	// or did not finish within the configured grace period.
	ErrGracefulStopFailed = errors.New("graceful stop failed")

	// ErrForceTerminateFailed indicates adapter forced termination failed.
	ErrForceTerminateFailed = errors.New("forced termination failed")

	// ErrWatchdogStopped indicates an operation was invoked on a shut-down watchdog.
	ErrWatchdogStopped = errors.New("watchdog has been shut down")
)
