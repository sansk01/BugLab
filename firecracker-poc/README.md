# BugLab Firecracker POC (Milestone 1: Safety Foundation)

This directory contains an isolated, unprivileged Go prototype for the
BugLab Firecracker/Jailer feasibility POC.

## Scope of Milestone 1

- `internal/safety`:
  - Strict run-ID validation (`ValidateRunID`)
  - Bounded stream reading and shared run log budgets (`BoundedReader`, `ReadBounded`, `ByteBudget`)
  - Explicit-secret diagnostic redaction (`Redactor`)

## Out of Scope / Non-Claims

- Does **not** integrate with `backend/`, `frontend/`, PostgreSQL, MongoDB, or `docs/code-runner-contract.md`.
- Does **not** install, configure, or invoke Firecracker, Jailer, KVM, cgroups, quotas, or vsock.
- Does **not** execute user-submitted JavaScript.
- Passing unit tests in this module verifies userspace helper logic only and does **not** prove VM or sandbox isolation.
