// Package safety provides small, unprivileged userspace primitives for the
// BugLab Firecracker feasibility POC.
//
// This milestone includes strict run-ID validation, bounded stream reading
// with configurable byte caps, and explicit-secret diagnostic redaction.
// It performs no privileged operations and does not verify Firecracker, Jailer,
// KVM, cgroup, storage-quota, or VM isolation.
package safety
