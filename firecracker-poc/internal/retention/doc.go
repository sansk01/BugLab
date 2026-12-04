// Package retention implements pure retention calculation and eligibility checks
// for BugLab Firecracker POC redacted logs (7 days) and run manifests/audit
// metadata (30 days) using an injected clock.
//
// This package performs no filesystem deletions and schedules no background jobs.
package retention
