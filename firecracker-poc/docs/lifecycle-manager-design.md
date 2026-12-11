# BugLab Firecracker POC — Milestone 3 Lifecycle Manager & Watchdog Design

## 1. Scope and Package Responsibilities

Milestone 3 introduces `firecracker-poc/internal/lifecycle/` as a userspace orchestration prototype coordinating sandbox runs from creation through completion, failure, cancellation, timeout enforcement, restart recovery, and cleanup.

| Component | File(s) | Responsibility |
| --- | --- | --- |
| Lifecycle Manager | `internal/lifecycle/manager.go` | Coordinates `CreateRun`, `StartRun`, `CompleteRun`, `FailRun`, `RequestCancellation`, `HandleTimeout`, `InitiateCleanup`, `GetStatus`, and `ListRuns` against `internal/registry`. |
| Watchdog Foundation | `internal/lifecycle/watchdog.go` | Monitors active runs against `MaxDuration`, deduplicates concurrent timeout workers, escalates graceful termination to forced termination after `GracePeriod`, and supports bounded `Shutdown`. |
| Crash Recovery | `internal/lifecycle/recovery.go` | Reconciles interrupted runs, leftover registry `.tmp` snapshots, and quarantine state conservatively after process restart via `RecoverAbandoned`. |
| Execution Adapter & Mock | `internal/lifecycle/adapter.go`, `internal/lifecycle/mock_adapter.go` | Defines `ExecutionAdapter` (`Start`, `RequestGracefulStop`, `ForceTerminate`, `WaitResult`) and a strictly in-memory `MockAdapter` for deterministic tests. |
| Clock & Errors | `internal/lifecycle/clock.go`, `internal/lifecycle/errors.go` | Abstracts `Clock` / `Timer` for deterministic deadline tests and defines typed lifecycle sentinel errors. |

Existing POC foundations remain authoritative and unchanged:
- `internal/safety`: run ID validation (`ValidateRunID`) and secret scrubbing (`Redactor`).
- `internal/registry`: single persistent source of truth (`registry.Store`), strict JSON schema/state machine enforcement, Linux FD pinning, and advisory `flock` locking.
- `internal/cleanup`: safe run-directory deletion and quarantine preservation (`cleanup.Cleaner`).

## 2. Run Lifecycle and State-Transition Rules

`internal/lifecycle` preserves all transition rules defined in `internal/registry.CanTransition` without altering the registry API or schema:

- **`CREATED`** -> `STAGED`, `FAILED`, `CLEANED`, `QUARANTINED`
- **`STAGED`** -> `CONFIGURED`, `FAILED`, `CLEANED`, `QUARANTINED`
- **`CONFIGURED`** -> `RUNNING`, `STOPPING`, `FAILED`, `CLEANED`, `QUARANTINED`
- **`RUNNING`** -> `STOPPING`, `STOPPED`, `FAILED`, `QUARANTINED` *(direct `RUNNING -> CLEANED` is prohibited)*
- **`STOPPING`** -> `STOPPED`, `FAILED`, `QUARANTINED` *(direct `STOPPING -> CLEANED` is prohibited)*
- **`STOPPED`** -> `CLEANED`, `FAILED`, `QUARANTINED`
- **`FAILED`** -> `CLEANED`, `QUARANTINED`
- **`QUARANTINED`** -> `CLEANED`
- **`CLEANED`** -> immutable terminal state

### Implemented Manager Invariants

1. **Explicit Success Requirement:** `CompleteRun` transitions `RUNNING -> STOPPED` only if `ExecutionAdapter.WaitResult` returns `Succeeded == true` with empty `Error` and no concurrent timeout, cancellation, or failure has occurred (`ErrLateSuccessRejected` / `ErrExecutionNotSucceeded`).
2. **Terminal & Failure Immutability Against Late Success:** `CLEANED` rejects every lifecycle mutation with `ErrTerminalState`. Timed-out active runs always transition through `STOPPING -> FAILED` (never clean `STOPPED`), relying on both persisted registry rules (`CanTransition(FAILED, STOPPED) == false`) and per-run flags so late completion can never promote a timed-out or cancelled run to success even across restarts.
3. **Graceful -> Forced Escalation:** `RequestCancellation` and `HandleTimeout` transition `CONFIGURED`/`RUNNING -> STOPPING`, call `ExecutionAdapter.RequestGracefulStop` bounded by `GracePeriod` (default `5s`), and escalate to `ExecutionAdapter.ForceTerminate` if graceful stop fails or the grace timer expires.
4. **Cleanup Safety & Single Execution:** `InitiateCleanup` rejects `RUNNING` and `STOPPING` runs (`ErrRunStillActive`), treats `CLEANED` and `QUARANTINED` as idempotent no-ops without calling `CleanRun` again, moves safe or absent workspaces (`OutcomeCleaned` / `OutcomeNotFound`) to `StatusCleaned`, and moves quarantined workspaces (`OutcomeQuarantined`) to `StatusQuarantined` with `RecoveryInfo` (`Reason`, `QuarantineDir`, `RecordedAt`, `OperatorNote`) preserved.
5. **Idempotent Safe Repeats:** Duplicate `CompleteRun` on an already cleanly stopped run (no error string, no timeout/cancel mark) returns the existing record without mutation; duplicate `RequestCancellation` on a cancelled run or duplicate `HandleTimeout` on a timed-out run returns safely without re-invoking adapter teardown.

### State Diagram

```mermaid
stateDiagram-v2
    [*] --> CREATED : CreateRun
    CREATED --> STAGED : "StartRun (stage)"
    CREATED --> FAILED : "FailRun / Cancel / Timeout / Recover"
    CREATED --> CLEANED : "InitiateCleanup (clean)"
    CREATED --> QUARANTINED : "InitiateCleanup (quarantine)"

    STAGED --> CONFIGURED : "StartRun (configure)"
    STAGED --> FAILED : "FailRun / Cancel / Timeout / Recover"
    STAGED --> CLEANED : "InitiateCleanup (clean)"
    STAGED --> QUARANTINED : "InitiateCleanup (quarantine)"

    CONFIGURED --> RUNNING : "StartRun (adapter Start ok)"
    CONFIGURED --> STOPPING : "Cancel / Timeout during start"
    CONFIGURED --> FAILED : "Start fail / FailRun / Recover"
    CONFIGURED --> CLEANED : "InitiateCleanup (clean)"
    CONFIGURED --> QUARANTINED : "InitiateCleanup (quarantine)"

    RUNNING --> STOPPED : "CompleteRun (adapter success)"
    RUNNING --> STOPPING : "RequestCancellation / HandleTimeout"
    RUNNING --> FAILED : "Adapter error / FailRun / Recover"

    STOPPING --> STOPPED : "Graceful cancellation ok"
    STOPPING --> FAILED : "Timeout / ForceTerminate / Recover"

    STOPPED --> CLEANED : "InitiateCleanup (clean)"
    STOPPED --> FAILED : FailRun
    STOPPED --> QUARANTINED : "InitiateCleanup (quarantine)"

    FAILED --> CLEANED : "InitiateCleanup (clean)"
    FAILED --> QUARANTINED : "InitiateCleanup (quarantine)"

    QUARANTINED --> CLEANED : "InitiateCleanup after manual resolution"
    CLEANED --> [*]
```

## 3. Execution Adapter Abstraction

```go
type ExecutionAdapter interface {
    Start(ctx context.Context, cfg ExecutionConfig) error
    RequestGracefulStop(ctx context.Context, runID string) error
    ForceTerminate(ctx context.Context, runID string) error
    WaitResult(ctx context.Context, runID string) (ExecutionResult, error)
}
```

### Milestone 3 Mock vs Future Firecracker Integration

- **Milestone 3 (`MockAdapter`):** Keeps all run states, call counters, event sequences, and synchronization channels strictly in memory. Zero OS processes, zero VMs, zero shell invocations, and zero JavaScript evaluation exist.
- **Future Firecracker Host Milestone:** A dedicated adapter package can implement `ExecutionAdapter` without changing `Manager`, `Watchdog`, or `recovery.go`:
  - `Start`: prepare per-run jailed artifacts/socket under the run sandbox directory, launch the supervisor/Jailer child process into its dedicated run cgroup, observe the unique guest boot marker on serial output, and complete the vsock health ping (`PING`/`PONG`).
  - `RequestGracefulStop`: send guest init shutdown over the vsock control protocol / bounded stop signal to the recorded supervisor PID.
  - `ForceTerminate`: verify exact process identity and start time, signal/freeze the run-specific cgroup subtree until zero tasks remain, and wait for exit.
  - `WaitResult`: return bounded exit/boot/health telemetry redacted before error reporting.

## 4. Watchdog Design

- **Dual Enforcement (In-Memory + Persisted):** Attached runs register exact deadlines (`TrackRun`), driving an event-driven wake timer in `Watchdog.Start(ctx)`. Independently, each monitor cycle and `ScanOnce` call queries `Manager.ListRuns` and checks persisted `UpdatedAt + MaxDuration` for runs in `CONFIGURED`, `RUNNING`, or `STOPPING`, ensuring restarts do not lose expiration tracking.
- **Single-Flight Per-Run Deduplication:** `Watchdog.inFlight` guarantees at most one worker processes timeout logic for a given `runID` at any time. Repeated `NotifyTimeout` or overlapping `ScanOnce` calls for an active timeout safely no-op.
- **Bounded Goroutine Pool:** Async dispatches acquire a slot from a fixed-capacity semaphore `sem` (`DefaultMaxWorkers = 4` unless overridden) instead of spawning unbounded goroutines.
- **Deterministic Clocks & Clean Shutdown:** `Clock` / `Timer` govern both `MaxDuration` wait timers and `GracePeriod` contexts inside termination. `Shutdown(ctx)` halts the monitor loop and awaits active timeout workers via `sync.WaitGroup` up to `ctx.Done()`.

## 5. Crash Recovery Behavior (`RecoverAbandoned`)

Upon restart, `RecoverAbandoned(ctx)` reconciles disk state conservatively in four steps:

1. **Registry Recovery (`Store.Recover`):** Cleans only provably superseded `.registry-*.tmp` snapshots; preserves incomplete, corrupt, or ambiguous temporary files (`PreservedTempFiles`) without promoting them. Errors abort recovery immediately with context.
2. **Quarantine Reconciliation (`Cleaner.ReconcileQuarantine`):** Reconciles `.quarantine` metadata/orphans conservatively while preserving ambiguous or corrupt quarantine entries and operator review notes. Errors propagate without continuing cleanup.
3. **Unfinished Run Reconciliation (`Store.List` -> per-run recovery):**
   - `CREATED`, `STAGED`, `CONFIGURED`, `RUNNING`, `STOPPING` are never promoted to `STOPPED`. Active/configured/stopping runs invoke best-effort `ForceTerminate`, transition to `FAILED` with `RecoveryInfo{Reason: "abandoned_unfinished_run", RecordedAt, OperatorNote}`, and (when `WithCleanRecoveredRuns(true)`, the default) call `InitiateCleanup` once to clean safe directories (`CLEANED`) or isolate ambiguous ones (`QUARANTINED`).
   - `CLEANED`, `QUARANTINED`, `STOPPED`, and pre-existing `FAILED` runs are left untouched on disk and not re-cleaned on repeated recovery runs, guaranteeing idempotency.
4. **Error Preservation:** All registry persistence errors (`ErrPostRenameDirSync`, lock conflicts, corrupt JSON) and cleanup failures are joined and returned in both the summary and error value.

## 6. Concurrency Model & Failure Scenarios

- **Leaf Locking Only:** `Manager.runLocks[runID]` protects short registry state reads/transitions and in-memory flag updates. Locks are **never held across blocking `ExecutionAdapter` calls** (`Start`, `RequestGracefulStop`, `ForceTerminate`, `WaitResult`), allowing concurrent `RequestCancellation` or `HandleTimeout` calls to preempt hung executions without deadlocking.
- **Per-Run Termination Coalescing:** When a cancellation or timeout enters `STOPPING`, `activeExecution.terminationInFlight` and `termDone` broadcast channel coalesce concurrent duplicate stop/timeout callers onto the single active termination worker.
- **Watchdog Lock Separation:** `Watchdog.mu` is never held while calling `Manager` methods, preventing lock-order cycles.
- **Rollback on Startup Persistence Failure:** If `adapter.Start` succeeds but persisting `StatusRunning` fails (or cancellation/timeout arrived while `adapter.Start` was in flight), `Manager` immediately invokes bounded adapter graceful/forced rollback termination so no execution leaks unrecorded.

## 7. Security Boundaries & Host Dependencies

- **Boundaries Enforced Here:**
  - Strict run ID validation via `safety.ValidateRunID`.
  - Redaction of configured/per-run secrets in persisted error strings via `safety.Redactor`.
  - No execution of user code, shells, OS child processes, Firecracker, or Jailer.
  - No modification to the BugLab Node.js backend, frontend, or `docs/code-runner-contract.md`.
  - Registry/cleanup security protections remain intact: on non-Linux hosts (`GOOS=windows`, `GOOS=darwin`), `registry.Store` and `cleanup.Cleaner` operations fail closed with `ErrUnsupportedPlatform`.
- **Unverified Host/Runtime Capabilities:** Real Firecracker boot, Jailer chroot/seccomp/UID isolation, KVM (`/dev/kvm`), cgroup v2 resource controls and cgroup emptiness verification, `virtio-vsock` host/guest communication, and OS-level cross-process supervision of live microVM processes remain unimplemented and untested pending an approved Linux Firecracker host milestone.
