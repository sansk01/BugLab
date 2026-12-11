// Package lifecycle provides the Milestone 3 userspace lifecycle orchestration,
// deterministic watchdog supervision, execution adapter abstraction, and crash
// recovery foundation for the BugLab Firecracker/Jailer POC.
//
// Security and architectural boundaries:
//   - Persistent run metadata is stored solely through internal/registry (no
//     duplicate or independent state store).
//   - Filesystem removal and quarantine continue through internal/cleanup.
//   - Run IDs and redacted diagnostic messages reuse internal/safety.
//   - Execution environments are abstracted behind ExecutionAdapter; only an
//     in-memory MockAdapter is implemented here. No Firecracker VM, Jailer binary,
//     host cgroup/namespace mutation, OS child process execution, or JavaScript
//     evaluation is performed by this package.
//   - No BugLab backend HTTP integration or XP logic lives in this package.
package lifecycle
