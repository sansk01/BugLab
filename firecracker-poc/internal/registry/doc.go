// Package registry provides a versioned, crash-conscious, symlink-safe JSON
// store for tracking BugLab Firecracker POC runs.
//
// Supported operations by platform:
//   - Cross-platform pure helpers & constructor validation: IsValidStatus,
//     IsTerminalStatus, CanTransition, WithClock, NewStore (path validation and
//     in-memory initialization only), and Store.Path.
//   - Linux-only storage and recovery operations: Store.Create, Store.Get,
//     Store.List, Store.Update, Store.InspectTempFiles, and Store.Recover.
//     On Linux, operations traverse from "/" without following symlinks, pin the
//     registry directory (dev, ino), enforce owner-only permissions (0700/0600)
//     and single-link regular files (Nlink == 1), reject FIFOs/special files via
//     O_NONBLOCK and post-open Fstat, bound JSON file sizes, enforce strict
//     schema/timestamp/terminal-state invariants, coordinate across processes via
//     verified advisory flock(2) on .registry.lock, and perform idempotent,
//     lossless crash recovery for leftover .registry-*.tmp files.
//   - Non-Linux targets (!linux, including Windows and macOS): all storage and
//     recovery operations fail closed immediately with ErrUnsupportedPlatform
//     without touching disk or substituting an in-process mutex for
//     cross-process locking.
package registry
