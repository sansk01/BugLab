package cleanup

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"buglab/firecracker-poc/internal/safety"
)

// QuarantineDirName is the hidden directory inside the base directory where
// ambiguous run entries are moved rather than deleted. Because safety.ValidateRunID
// rejects leading dots, no valid run ID can collide with this name.
const QuarantineDirName = ".quarantine"

const (
	quarantineLockName       = ".quarantine.lock"
	DefaultMaxDirEntries     = 10000
	DefaultMaxRetainedDirFDs = 512
)

// Outcome describes the action taken by CleanRun.
type Outcome string

const (
	OutcomeCleaned     Outcome = "CLEANED"
	OutcomeNotFound    Outcome = "NOT_FOUND"
	OutcomeQuarantined Outcome = "QUARANTINED"
)

var (
	// ErrInvalidBaseDir is returned when the configured base directory is empty or invalid.
	ErrInvalidBaseDir = errors.New("cleanup base directory is invalid")

	// ErrBaseDirTarget is returned when an operation attempts to target the base directory itself.
	ErrBaseDirTarget = errors.New("refusing to clean the base directory itself")

	// ErrBaseDirIdentityChanged is returned when baseDir's device or inode changes
	// during validation or after Cleaner creation.
	ErrBaseDirIdentityChanged = errors.New("base directory identity changed")

	// ErrSymlinkEscape is returned when a symlink target escapes or attempts to alias another entry.
	ErrSymlinkEscape = errors.New("symlink escape attempt rejected")

	// ErrAmbiguousMount is returned when a run path crosses a filesystem mount boundary.
	ErrAmbiguousMount = errors.New("run entry crosses filesystem boundary")

	// ErrUnsupportedPlatform is returned on platforms lacking directory-FD openat/unlinkat support.
	ErrUnsupportedPlatform = errors.New("symlink-safe directory-FD cleanup requires Linux")

	// ErrRenameNoReplaceUnsupported is returned when RENAME_NOREPLACE is unavailable.
	ErrRenameNoReplaceUnsupported = errors.New("no-replace rename primitive is unsupported on this kernel or filesystem")

	// ErrQuarantineNotFound is returned when a requested quarantine entry does not exist.
	ErrQuarantineNotFound = errors.New("quarantine record not found")

	// ErrInvalidRecoveryDecision is returned when an operator recovery decision is invalid.
	ErrInvalidRecoveryDecision = errors.New("invalid recovery decision")

	// ErrTooManyEntries is returned when a cleanup or quarantine directory scan exceeds its entry cap.
	ErrTooManyEntries = errors.New("directory entry limit exceeded")

	// ErrQuarantineConflict is returned when quarantine metadata state conflicts with an update.
	ErrQuarantineConflict = errors.New("quarantine metadata state conflict")

	// ErrInvalidMaxEntries is returned when an invalid directory entry limit is configured.
	ErrInvalidMaxEntries = errors.New("maximum directory entry limit must be positive")

	// ErrInvalidMaxRetainedDirFDs is returned when an invalid directory FD retention limit is configured.
	ErrInvalidMaxRetainedDirFDs = errors.New("maximum retained directory FD limit must be positive")

	// ErrNotRegularFile is returned when a metadata or lock path resolves to a non-regular file such as a FIFO.
	ErrNotRegularFile = errors.New("expected regular file")
)

type dirIdentity struct {
	dev uint64
	ino uint64
}

type cleanupHooks struct {
	beforeBaseVerify         func()
	afterInspect             func()
	beforeEntryDelete        func(name string)
	afterPendingMetadata     func(quarantineID string) bool
	beforeMoveToQuarantine   func(quarantineID string)
	afterMoveCollisionCrash  func(quarantineID string) bool
	afterQuarantineMove      func(quarantineID string) bool
	beforeMetadataReplace    func(metaName string)
	beforeMetadataFinalize   func(quarantineID string)
	beforeDecisionWrite      func(quarantineID string)
	beforeOrphanSidecarWrite func(metaName string)
	beforeMetadataRead       func(metaName string)
	beforeLockVerify         func()
	afterLockAcquire         func()
	whileReadingDir          func()
}

// CleanupResult reports the outcome of a CleanRun call.
type CleanupResult struct {
	RunID      string
	Outcome    Outcome
	Quarantine *QuarantineRecord
}

// Cleaner removes or quarantines POC run directories strictly beneath baseDir.
//
// Security and concurrency guarantees and limits:
//   - Base directory pinning: NewCleaner traverses "/" -> baseDir using
//     O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC and pins (dev, ino) upfront, failing
//     explicitly if the directory does not exist or cannot be verified safely.
//     User-space filesystem checks cannot defeat a privileged actor (e.g., root
//     or CAP_SYS_ADMIN) capable of remounting paths, swapping directories, or
//     changing ownership.
//   - Nested FD retention and check-to-unlink races: CleanRun keeps runFD and a
//     bounded set of inspected subdirectory FDs open from inspection through
//     deletion rather than reopening nested subdirectories by name. Unprivileged
//     POSIX directories still have an unavoidable window between
//     fstatat/readlinkat revalidation and unlinkat/unlinkat(AT_REMOVEDIR); callers
//     must stop untrusted workload/VM writers before invoking CleanRun.
//   - Quarantine metadata locking: Cross-process quarantine state transitions
//     are serialized via advisory flock(2) on .quarantine/.quarantine.lock
//     opened relative to the validated quarantine FD with O_NOFOLLOW|O_CLOEXEC.
//     Advisory flock coordinates cooperating processes only and does not
//     constrain uncooperative or privileged actors.
type Cleaner struct {
	mu                sync.Mutex
	baseDir           string
	now               func() time.Time
	maxDirEntries     int
	maxRetainedDirFDs int
	configErr         error
	pinnedID          *dirIdentity
	hooks             *cleanupHooks
}

// CleanerOption configures optional Cleaner behavior.
type CleanerOption func(*Cleaner)

// WithClock overrides the clock used for quarantine timestamps.
func WithClock(now func() time.Time) CleanerOption {
	return func(c *Cleaner) {
		if now != nil {
			c.now = now
		}
	}
}

// WithMaxDirEntries overrides the maximum number of directory entries read per
// operation before failing with ErrTooManyEntries.
func WithMaxDirEntries(limit int) CleanerOption {
	return func(c *Cleaner) {
		if limit <= 0 {
			c.configErr = ErrInvalidMaxEntries
			return
		}
		c.maxDirEntries = limit
	}
}

// WithMaxRetainedDirFDs overrides the maximum number of nested subdirectory FDs
// retained from inspection through deletion before failing safe to quarantine.
func WithMaxRetainedDirFDs(limit int) CleanerOption {
	return func(c *Cleaner) {
		if limit <= 0 {
			c.configErr = ErrInvalidMaxRetainedDirFDs
			return
		}
		c.maxRetainedDirFDs = limit
	}
}

// NewCleaner creates a Cleaner bound to baseDir. On Linux, it verifies the full
// path from "/" without following symlinks and pins (dev, ino) upfront,
// returning an explicit error if pinning cannot be established.
func NewCleaner(baseDir string, opts ...CleanerOption) (*Cleaner, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, ErrInvalidBaseDir
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidBaseDir, err)
	}
	cleaned := filepath.Clean(absBase)
	if cleaned == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: filesystem root is not permitted", ErrInvalidBaseDir)
	}

	c := &Cleaner{
		baseDir:           cleaned,
		now:               func() time.Time { return time.Now().UTC() },
		maxDirEntries:     DefaultMaxDirEntries,
		maxRetainedDirFDs: DefaultMaxRetainedDirFDs,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.configErr != nil {
		return nil, c.configErr
	}

	if err := c.pinBaseIdentityPlatform(); err != nil {
		return nil, err
	}
	return c, nil
}

// BaseDir returns the cleaned absolute base directory path.
func (c *Cleaner) BaseDir() string {
	return c.baseDir
}

// CleanRun validates runID and either deletes the run directory using anchored
// directory descriptors, returns OutcomeNotFound if absent, rejects symlink
// escapes, or moves ambiguous directories into baseDir/.quarantine.
//
// Calling CleanRun more than once for a cleaned or missing run is idempotent.
func (c *Cleaner) CleanRun(runID string) (CleanupResult, error) {
	if runID == "" || runID == "." || filepath.Clean(runID) == c.baseDir {
		return CleanupResult{}, fmt.Errorf("%w: invalid target %q", ErrBaseDirTarget, runID)
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return CleanupResult{}, err
	}

	joined := filepath.Clean(filepath.Join(c.baseDir, runID))
	if joined == c.baseDir {
		return CleanupResult{}, ErrBaseDirTarget
	}
	rel, err := filepath.Rel(c.baseDir, joined)
	if err != nil || rel != runID || rel == "." || strings.HasPrefix(rel, "..") {
		return CleanupResult{}, ErrBaseDirTarget
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cleanRunPlatform(runID)
}
