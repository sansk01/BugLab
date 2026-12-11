package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"buglab/firecracker-poc/internal/safety"
)

const (
	// CurrentSchemaVersion is the only supported registry JSON schema version.
	CurrentSchemaVersion = 1

	// DefaultRegistryFilename is the file name used inside the registry directory.
	DefaultRegistryFilename = "registry.json"

	// DefaultMaxRegistryFileBytes caps the maximum accepted size of registry.json (4 MiB).
	DefaultMaxRegistryFileBytes int64 = 4 * 1024 * 1024

	// DefaultMaxDirEntries caps the number of directory entries scanned during temp recovery.
	DefaultMaxDirEntries = 10000

	maxRegistryJSONDepth = 512

	tempFilePrefix = ".registry-"
	tempFileSuffix = ".tmp"
)

// Status represents the lifecycle state of a tracked POC run.
type Status string

const (
	StatusCreated     Status = "CREATED"
	StatusStaged      Status = "STAGED"
	StatusConfigured  Status = "CONFIGURED"
	StatusRunning     Status = "RUNNING"
	StatusStopping    Status = "STOPPING"
	StatusStopped     Status = "STOPPED"
	StatusCleaned     Status = "CLEANED"
	StatusFailed      Status = "FAILED"
	StatusQuarantined Status = "QUARANTINED"
)

var (
	// ErrInvalidBaseDir is returned when the registry directory path is empty or invalid.
	ErrInvalidBaseDir = errors.New("registry directory must not be empty or invalid")

	// ErrDuplicateRunID is returned when Create is called for an existing run ID.
	ErrDuplicateRunID = errors.New("run ID already exists in registry")

	// ErrRunNotFound is returned when a requested run ID does not exist.
	ErrRunNotFound = errors.New("run ID not found in registry")

	// ErrInvalidStatus is returned when a run status is unrecognized.
	ErrInvalidStatus = errors.New("invalid run status")

	// ErrInvalidStatusTransition is returned when a status transition is not permitted
	// or when an update attempts to mutate a terminal status.
	ErrInvalidStatusTransition = errors.New("invalid run status transition")

	// ErrCorruptRegistry is returned when the registry file cannot be parsed or fails validation.
	ErrCorruptRegistry = errors.New("registry file is corrupt or invalid")

	// ErrUnsupportedVersion is returned when the registry schema version is not supported.
	ErrUnsupportedVersion = errors.New("unsupported registry schema version")

	// ErrSymlinkEscape is returned when the registry directory, ancestor, file, or lock is a symlink.
	ErrSymlinkEscape = errors.New("symlink encountered in registry path")

	// ErrNotRegularFile is returned when a registry, lock, or temp path is not a regular file (e.g. FIFO).
	ErrNotRegularFile = errors.New("expected regular file in registry")

	// ErrInsecurePermissions is returned when registry directory or files have overly permissive mode or wrong owner.
	ErrInsecurePermissions = errors.New("registry permissions or ownership are insecure")

	// ErrDirIdentityChanged is returned when the pinned registry directory device or inode changes.
	ErrDirIdentityChanged = errors.New("registry directory identity changed")

	// ErrLockConflict is returned when .registry.lock is missing, replaced, or compromised.
	ErrLockConflict = errors.New("registry lockfile missing or compromised")

	// ErrRegistryTooLarge is returned when reading or encoding registry.json exceeds the maximum permitted byte limit.
	ErrRegistryTooLarge = errors.New("registry file exceeds maximum permitted size")

	// ErrPostRenameDirSync is returned when atomic rename succeeded (so the new state may already
	// be visible in registry.json on disk) but syncing the parent directory failed.
	ErrPostRenameDirSync = errors.New("registry renamed on disk but parent directory fsync failed")

	// ErrInvalidTimestamp is returned when a required timestamp is zero or regresses before CreatedAt.
	ErrInvalidTimestamp = errors.New("invalid registry timestamp")

	// ErrInvalidRecovery is returned when recovery metadata is invalid (e.g. empty reason).
	ErrInvalidRecovery = errors.New("invalid registry recovery metadata")

	// ErrTooManyEntries is returned when a registry directory scan exceeds its entry limit.
	ErrTooManyEntries = errors.New("registry directory entry limit exceeded")

	// ErrUnsupportedPlatform is returned on non-Linux platforms where Linux
	// directory-FD symlink traversal, permissions/hardlink verification, and
	// cross-process advisory flock(2) guarantees are unavailable.
	ErrUnsupportedPlatform = errors.New("symlink-safe and cross-process locked registry requires Linux")
)

var allowedTransitions = map[Status]map[Status]bool{
	StatusCreated: {
		StatusStaged:      true,
		StatusFailed:      true,
		StatusCleaned:     true,
		StatusQuarantined: true,
	},
	StatusStaged: {
		StatusConfigured:  true,
		StatusFailed:      true,
		StatusCleaned:     true,
		StatusQuarantined: true,
	},
	StatusConfigured: {
		StatusRunning:     true,
		StatusStopping:    true,
		StatusFailed:      true,
		StatusCleaned:     true,
		StatusQuarantined: true,
	},
	StatusRunning: {
		StatusStopping:    true,
		StatusStopped:     true,
		StatusFailed:      true,
		StatusQuarantined: true,
	},
	StatusStopping: {
		StatusStopped:     true,
		StatusFailed:      true,
		StatusQuarantined: true,
	},
	StatusStopped: {
		StatusCleaned:     true,
		StatusFailed:      true,
		StatusQuarantined: true,
	},
	StatusFailed: {
		StatusCleaned:     true,
		StatusQuarantined: true,
	},
	StatusQuarantined: {
		StatusCleaned: true,
	},
	StatusCleaned: {},
}

// IsValidStatus reports whether status is a recognized POC run status.
func IsValidStatus(status Status) bool {
	_, ok := allowedTransitions[status]
	return ok
}

// IsTerminalStatus reports whether status permits no further lifecycle transitions.
func IsTerminalStatus(status Status) bool {
	targets, ok := allowedTransitions[status]
	return ok && len(targets) == 0
}

// CanTransition reports whether transitioning from current to next is permitted.
func CanTransition(current, next Status) bool {
	targets, ok := allowedTransitions[current]
	if !ok {
		return false
	}
	return targets[next]
}

// RecoveryInfo records operator-visible error or quarantine recovery context.
type RecoveryInfo struct {
	Reason        string    `json:"reason"`
	QuarantineDir string    `json:"quarantineDir,omitempty"`
	RecordedAt    time.Time `json:"recordedAt"`
	OperatorNote  string    `json:"operatorNote,omitempty"`
}

// RunRecord stores persistent state for a single POC run.
type RunRecord struct {
	RunID     string        `json:"runId"`
	Status    Status        `json:"status"`
	CreatedAt time.Time     `json:"createdAt"`
	UpdatedAt time.Time     `json:"updatedAt"`
	Error     string        `json:"error,omitempty"`
	Recovery  *RecoveryInfo `json:"recovery,omitempty"`
}

// RegistryFile is the versioned JSON envelope persisted on disk.
type RegistryFile struct {
	Version int                  `json:"version"`
	Runs    map[string]RunRecord `json:"runs"`
}

// UpdateRequest describes an explicit update to an existing run record.
type UpdateRequest struct {
	Status     Status
	Error      *string
	Recovery   *RecoveryInfo
	ClearError bool
}

// TempFileStatus classifies a discovered .registry-*.tmp artifact.
type TempFileStatus string

const (
	TempCleaned             TempFileStatus = "CLEANED_SUPERSEDED"
	TempPreservedIncomplete TempFileStatus = "PRESERVED_INCOMPLETE"
	TempPreservedAmbiguous  TempFileStatus = "PRESERVED_AMBIGUOUS"
	TempPreservedCorrupt    TempFileStatus = "PRESERVED_CORRUPT"
)

// TempFileFinding describes a leftover .registry-*.tmp artifact observed during
// inspection or crash recovery.
type TempFileFinding struct {
	Name   string
	Status TempFileStatus
	Reason string
	Runs   int
	Error  string
}

// RecoveryReport summarizes .registry-*.tmp inspection and idempotent cleanup.
type RecoveryReport struct {
	TempFiles          []TempFileFinding
	CleanedTempFiles   []string
	PreservedTempFiles []string
}

type dirIdentity struct {
	dev uint64
	ino uint64
}

type registryHooks struct {
	beforeDirVerify  func()
	beforeLockVerify func()
	afterLockAcquire func()
	whileReadingDir  func()
	beforeReadFile   func(name string)
	beforeRename     func()
	beforeTempUnlink func(tmpName string)
}

// fileOps abstracts low-level atomic file operations so tests can inject
// createTemp, write, fsync, close, rename, and directory-sync failures cleanly.
type fileOps struct {
	createTemp func(dirFD int, dirPath string) (*os.File, string, error)
	writeAll   func(f *os.File, data []byte) error
	syncFile   func(f *os.File) error
	closeFile  func(f *os.File) error
	rename     func(dirFD int, dirPath, oldName, newName string) error
	syncDir    func(dirFD int, dirPath string) error
	remove     func(dirFD int, dirPath, name string) error
}

func defaultWriteAll(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
	}
	return nil
}

// Store manages persistent run records in a single versioned JSON file.
//
// Atomic persistence and failure semantics:
//   - Writes to a temp file (.registry-*.tmp, 0600) -> fsync temp -> close temp ->
//     rename over registry.json -> fsync parent directory.
//   - If any step before rename fails, the temp file is removed and the prior
//     registry.json remains untouched on disk.
//   - If parent-directory fsync fails AFTER rename succeeded, registry.json on
//     disk already points to the new data (no temp file remains), while directory
//     crash durability is unconfirmed; ErrPostRenameDirSync is returned so callers
//     never mistake the on-disk state for the old registry.
//   - Leftover .registry-*.tmp files from hard crashes are never automatically
//     promoted into registry.json; use InspectTempFiles / Recover to inspect
//     and idempotently remove only temp files that identically match the valid
//     live registry.json. Any differing temp snapshot is preserved because
//     schema v1 carries no causal commit sequence or provenance metadata.
//   - Requires Linux for all storage and recovery operations (Create, Get, List,
//     Update, InspectTempFiles, Recover); non-Linux builds fail closed with
//     ErrUnsupportedPlatform rather than substituting an in-process mutex.
type Store struct {
	mu            sync.Mutex
	dir           string
	filePath      string
	now           func() time.Time
	maxFileBytes  int64
	maxDirEntries int
	pinnedDirID   *dirIdentity
	hooks         *registryHooks
	ops           fileOps
}

// StoreOption configures optional Store behavior such as an injected clock.
type StoreOption func(*Store)

// WithClock overrides the Store's clock function (defaults to UTC time.Now).
func WithClock(now func() time.Time) StoreOption {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// NewStore creates a Store rooted at dir, storing records in registry.json.
// When dir already exists on Linux, its path is validated without following
// symlinks and its identity (dev, ino) is pinned upfront. Missing directories
// are not created until Create is called, while existing ancestor components
// are verified not to traverse symlinks.
//
// Constructor validation and Store.Path preserve cross-platform build
// compatibility, but Create, Get, List, Update, InspectTempFiles, and Recover
// fail closed with ErrUnsupportedPlatform on non-Linux platforms.
func NewStore(dir string, opts ...StoreOption) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, ErrInvalidBaseDir
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve registry dir: %v", ErrInvalidBaseDir, err)
	}
	cleaned := filepath.Clean(absDir)
	if cleaned == string(filepath.Separator) || filepath.Dir(cleaned) == cleaned {
		return nil, fmt.Errorf("%w: filesystem root is not permitted", ErrInvalidBaseDir)
	}

	s := &Store{
		dir:           cleaned,
		filePath:      filepath.Join(cleaned, DefaultRegistryFilename),
		now:           func() time.Time { return time.Now().UTC() },
		maxFileBytes:  DefaultMaxRegistryFileBytes,
		maxDirEntries: DefaultMaxDirEntries,
		ops:           defaultFileOps(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	if err := s.initPinPlatform(); err != nil {
		return nil, err
	}
	return s, nil
}

// Path returns the full path to the registry JSON file.
func (s *Store) Path() string {
	return s.filePath
}

// Create inserts a new run record in StatusCreated. Duplicate run IDs are rejected.
// Returns ErrUnsupportedPlatform on non-Linux targets.
func (s *Store) Create(runID string) (RunRecord, error) {
	if err := platformSupported(); err != nil {
		return RunRecord{}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return RunRecord{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, closeDir, err := s.ensureRegistryDirPlatform()
	if err != nil {
		return RunRecord{}, err
	}
	defer closeDir()

	unlock, lockID, err := s.acquireFileLockChecked(dirFD)
	if err != nil {
		return RunRecord{}, fmt.Errorf("acquire registry lock: %w", err)
	}
	defer unlock()

	reg, exists, err := s.loadLockedPlatform(dirFD)
	if err != nil {
		return RunRecord{}, err
	}
	if !exists {
		reg = RegistryFile{
			Version: CurrentSchemaVersion,
			Runs:    make(map[string]RunRecord),
		}
	}

	if _, duplicate := reg.Runs[runID]; duplicate {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrDuplicateRunID, runID)
	}

	now := s.now().UTC()
	if now.IsZero() {
		return RunRecord{}, fmt.Errorf("%w: clock returned zero time", ErrInvalidTimestamp)
	}

	rec := RunRecord{
		RunID:     runID,
		Status:    StatusCreated,
		CreatedAt: now,
		UpdatedAt: now,
	}
	reg.Runs[runID] = rec

	if err := s.verifyLockBeforeMutation(dirFD, lockID); err != nil {
		return RunRecord{}, err
	}
	if err := s.saveLockedPlatform(dirFD, lockID, reg); err != nil {
		return RunRecord{}, err
	}
	return cloneRunRecord(rec), nil
}

// Get retrieves the run record for runID. If no registry directory or file exists
// yet, it returns ErrRunNotFound without creating anything.
// Returns ErrUnsupportedPlatform on non-Linux targets.
func (s *Store) Get(runID string) (RunRecord, error) {
	if err := platformSupported(); err != nil {
		return RunRecord{}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return RunRecord{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, existsDir, closeDir, err := s.openExistingRegistryDirPlatform()
	if err != nil {
		return RunRecord{}, err
	}
	if !existsDir {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	defer closeDir()

	unlock, lockID, err := s.acquireFileLockChecked(dirFD)
	if err != nil {
		return RunRecord{}, fmt.Errorf("acquire registry lock: %w", err)
	}
	defer unlock()

	reg, exists, err := s.loadLockedPlatform(dirFD)
	if err != nil {
		return RunRecord{}, err
	}
	if err := s.verifyLockAfterRead(dirFD, lockID); err != nil {
		return RunRecord{}, err
	}
	if !exists {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}

	rec, ok := reg.Runs[runID]
	if !ok {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	return cloneRunRecord(rec), nil
}

// List returns all run records sorted by CreatedAt then RunID.
// Returns ErrUnsupportedPlatform on non-Linux targets.
func (s *Store) List() ([]RunRecord, error) {
	if err := platformSupported(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, existsDir, closeDir, err := s.openExistingRegistryDirPlatform()
	if err != nil {
		return nil, err
	}
	if !existsDir {
		return nil, nil
	}
	defer closeDir()

	unlock, lockID, err := s.acquireFileLockChecked(dirFD)
	if err != nil {
		return nil, fmt.Errorf("acquire registry lock: %w", err)
	}
	defer unlock()

	reg, exists, err := s.loadLockedPlatform(dirFD)
	if err != nil {
		return nil, err
	}
	if err := s.verifyLockAfterRead(dirFD, lockID); err != nil {
		return nil, err
	}
	if !exists || len(reg.Runs) == 0 {
		return nil, nil
	}

	out := make([]RunRecord, 0, len(reg.Runs))
	for _, rec := range reg.Runs {
		out = append(out, cloneRunRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].RunID < out[j].RunID
	})
	return out, nil
}

// Update applies explicit changes to an existing run record after validating
// the run ID, lifecycle transitions, terminal-state immutability, timestamps,
// and recovery metadata.
// Returns ErrUnsupportedPlatform on non-Linux targets.
func (s *Store) Update(runID string, req UpdateRequest) (RunRecord, error) {
	if err := platformSupported(); err != nil {
		return RunRecord{}, err
	}
	if err := safety.ValidateRunID(runID); err != nil {
		return RunRecord{}, err
	}
	if req.Status != "" && !IsValidStatus(req.Status) {
		return RunRecord{}, fmt.Errorf("%w: %q", ErrInvalidStatus, req.Status)
	}
	if req.Recovery != nil && strings.TrimSpace(req.Recovery.Reason) == "" {
		return RunRecord{}, fmt.Errorf("%w: recovery reason must not be empty", ErrInvalidRecovery)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dirFD, existsDir, closeDir, err := s.openExistingRegistryDirPlatform()
	if err != nil {
		return RunRecord{}, err
	}
	if !existsDir {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	defer closeDir()

	unlock, lockID, err := s.acquireFileLockChecked(dirFD)
	if err != nil {
		return RunRecord{}, fmt.Errorf("acquire registry lock: %w", err)
	}
	defer unlock()

	reg, exists, err := s.loadLockedPlatform(dirFD)
	if err != nil {
		return RunRecord{}, err
	}
	if !exists {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}

	rec, ok := reg.Runs[runID]
	if !ok {
		return RunRecord{}, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}

	// Terminal states (such as StatusCleaned) are strictly immutable, including
	// same-status or metadata-only updates.
	if IsTerminalStatus(rec.Status) {
		return RunRecord{}, fmt.Errorf("%w: terminal status %s is immutable", ErrInvalidStatusTransition, rec.Status)
	}

	if req.Status != "" && req.Status != rec.Status {
		if !CanTransition(rec.Status, req.Status) {
			return RunRecord{}, fmt.Errorf("%w: %s -> %s", ErrInvalidStatusTransition, rec.Status, req.Status)
		}
		rec.Status = req.Status
	}

	if req.ClearError {
		rec.Error = ""
	} else if req.Error != nil {
		rec.Error = *req.Error
	}

	now := s.now().UTC()
	if now.IsZero() {
		return RunRecord{}, fmt.Errorf("%w: clock returned zero time", ErrInvalidTimestamp)
	}
	if now.Before(rec.CreatedAt) {
		return RunRecord{}, fmt.Errorf("%w: updatedAt %s precedes createdAt %s", ErrInvalidTimestamp, now.Format(time.RFC3339Nano), rec.CreatedAt.Format(time.RFC3339Nano))
	}
	if now.Before(rec.UpdatedAt) {
		return RunRecord{}, fmt.Errorf("%w: updatedAt %s precedes previous updatedAt %s", ErrInvalidTimestamp, now.Format(time.RFC3339Nano), rec.UpdatedAt.Format(time.RFC3339Nano))
	}

	if req.Recovery != nil {
		cp := *req.Recovery
		if cp.RecordedAt.IsZero() {
			cp.RecordedAt = now
		} else {
			cp.RecordedAt = cp.RecordedAt.UTC()
			if cp.RecordedAt.Before(rec.CreatedAt) {
				return RunRecord{}, fmt.Errorf("%w: recovery recordedAt %s precedes createdAt %s", ErrInvalidTimestamp, cp.RecordedAt.Format(time.RFC3339Nano), rec.CreatedAt.Format(time.RFC3339Nano))
			}
		}
		rec.Recovery = &cp
	}

	rec.UpdatedAt = now
	reg.Runs[runID] = rec

	if err := s.verifyLockBeforeMutation(dirFD, lockID); err != nil {
		return RunRecord{}, err
	}
	if err := s.saveLockedPlatform(dirFD, lockID, reg); err != nil {
		return RunRecord{}, err
	}
	return cloneRunRecord(rec), nil
}

// InspectTempFiles discovers any leftover .registry-*.tmp files in the registry
// directory without modifying or removing any files.
// Returns ErrUnsupportedPlatform on non-Linux targets.
func (s *Store) InspectTempFiles() ([]TempFileFinding, error) {
	if err := platformSupported(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	report, err := s.recoverPlatform(false)
	if err != nil && len(report.TempFiles) == 0 {
		return nil, err
	}
	return report.TempFiles, err
}

// Recover inspects leftover .registry-*.tmp files after interrupted writes.
// Incomplete, corrupt, symlinked, non-regular, hardlinked, or differing temp
// files are preserved for inspection and never auto-promoted into registry.json.
// Only non-empty temp snapshots whose schema version, run set, statuses,
// timestamps, and error/recovery fields identically match a valid live
// registry.json are unlinked under lock verification and directory fsync.
// Returns ErrUnsupportedPlatform on non-Linux targets.
func (s *Store) Recover() (RecoveryReport, error) {
	if err := platformSupported(); err != nil {
		return RecoveryReport{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.recoverPlatform(true)
}

var (
	allowedRegistryTopKeys = map[string]struct{}{
		"version": {},
		"runs":    {},
	}
	allowedRunRecordKeys = map[string]struct{}{
		"runId":     {},
		"status":    {},
		"createdAt": {},
		"updatedAt": {},
		"error":     {},
		"recovery":  {},
	}
	allowedRecoveryInfoKeys = map[string]struct{}{
		"reason":        {},
		"quarantineDir": {},
		"recordedAt":    {},
		"operatorNote":  {},
	}
)

func validateRegistryBytes(data []byte) (RegistryFile, error) {
	var topMap map[string]json.RawMessage
	if err := decodeStrictJSON(data, &topMap, false); err != nil {
		return RegistryFile{}, fmt.Errorf("%w: %v", ErrCorruptRegistry, err)
	}
	rawVer, hasVer := topMap["version"]
	if !hasVer || bytes.Equal(bytes.TrimSpace(rawVer), []byte("null")) {
		return RegistryFile{}, fmt.Errorf("%w: missing schema version", ErrCorruptRegistry)
	}
	var version int
	if err := decodeStrictJSON(rawVer, &version, false); err != nil {
		return RegistryFile{}, fmt.Errorf("%w: invalid schema version: %v", ErrCorruptRegistry, err)
	}
	if version != CurrentSchemaVersion {
		return RegistryFile{}, fmt.Errorf("%w: got %d, want %d", ErrUnsupportedVersion, version, CurrentSchemaVersion)
	}

	if err := validateCanonicalSchemaV1Keys(topMap); err != nil {
		return RegistryFile{}, err
	}

	var reg RegistryFile
	if err := decodeStrictJSON(data, &reg, true); err != nil {
		return RegistryFile{}, fmt.Errorf("%w: %v", ErrCorruptRegistry, err)
	}
	if reg.Runs == nil {
		return RegistryFile{}, fmt.Errorf("%w: missing runs map", ErrCorruptRegistry)
	}

	for key, rec := range reg.Runs {
		if err := safety.ValidateRunID(key); err != nil {
			return RegistryFile{}, fmt.Errorf("%w: invalid map key %q: %v", ErrCorruptRegistry, key, err)
		}
		if rec.RunID != key {
			return RegistryFile{}, fmt.Errorf("%w: record runId %q does not match key %q", ErrCorruptRegistry, rec.RunID, key)
		}
		if !IsValidStatus(rec.Status) {
			return RegistryFile{}, fmt.Errorf("%w: record %q has invalid status %q", ErrCorruptRegistry, key, rec.Status)
		}
		if rec.CreatedAt.IsZero() || rec.UpdatedAt.IsZero() {
			return RegistryFile{}, fmt.Errorf("%w: record %q has zero timestamp", ErrCorruptRegistry, key)
		}
		if rec.UpdatedAt.Before(rec.CreatedAt) {
			return RegistryFile{}, fmt.Errorf("%w: record %q has updatedAt earlier than createdAt", ErrCorruptRegistry, key)
		}
		if rec.Recovery != nil {
			if strings.TrimSpace(rec.Recovery.Reason) == "" {
				return RegistryFile{}, fmt.Errorf("%w: record %q has recovery metadata without reason", ErrCorruptRegistry, key)
			}
			if rec.Recovery.RecordedAt.IsZero() {
				return RegistryFile{}, fmt.Errorf("%w: record %q has recovery metadata with zero recordedAt", ErrCorruptRegistry, key)
			}
			if rec.Recovery.RecordedAt.Before(rec.CreatedAt) {
				return RegistryFile{}, fmt.Errorf("%w: record %q has recovery recordedAt earlier than createdAt", ErrCorruptRegistry, key)
			}
		}
	}

	return reg, nil
}

func validateCanonicalSchemaV1Keys(topMap map[string]json.RawMessage) error {
	if err := validateAllowedKeys(topMap, allowedRegistryTopKeys, "top-level"); err != nil {
		return err
	}
	rawRuns, hasRuns := topMap["runs"]
	if !hasRuns || bytes.Equal(bytes.TrimSpace(rawRuns), []byte("null")) {
		return fmt.Errorf("%w: missing runs map", ErrCorruptRegistry)
	}
	var runsMap map[string]json.RawMessage
	if err := decodeStrictJSON(rawRuns, &runsMap, false); err != nil {
		return fmt.Errorf("%w: invalid runs map: %v", ErrCorruptRegistry, err)
	}
	for runID, rawRec := range runsMap {
		if bytes.Equal(bytes.TrimSpace(rawRec), []byte("null")) {
			return fmt.Errorf("%w: record %q must not be null", ErrCorruptRegistry, runID)
		}
		var recMap map[string]json.RawMessage
		if err := decodeStrictJSON(rawRec, &recMap, false); err != nil {
			return fmt.Errorf("%w: record %q invalid JSON object: %v", ErrCorruptRegistry, runID, err)
		}
		if err := validateAllowedKeys(recMap, allowedRunRecordKeys, fmt.Sprintf("record %q", runID)); err != nil {
			return err
		}
		if rawRecov, hasRecov := recMap["recovery"]; hasRecov && !bytes.Equal(bytes.TrimSpace(rawRecov), []byte("null")) {
			var recovMap map[string]json.RawMessage
			if err := decodeStrictJSON(rawRecov, &recovMap, false); err != nil {
				return fmt.Errorf("%w: record %q invalid recovery JSON object: %v", ErrCorruptRegistry, runID, err)
			}
			if err := validateAllowedKeys(recovMap, allowedRecoveryInfoKeys, fmt.Sprintf("record %q recovery", runID)); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateAllowedKeys(fields map[string]json.RawMessage, allowed map[string]struct{}, scope string) error {
	for k := range fields {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("%w: %s contains unknown or non-canonical field %q", ErrCorruptRegistry, scope, k)
		}
	}
	return nil
}

func validateJSONStrictTokens(data []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("empty file")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := validateJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxRegistryJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, kErr := dec.Token()
			if kErr != nil {
				return kErr
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("expected JSON string key, got %T", kTok)
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := validateJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim('}') {
			return fmt.Errorf("expected closing '}', got %v", endTok)
		}
		return nil
	case '[':
		for dec.More() {
			if err := validateJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if endTok != json.Delim(']') {
			return fmt.Errorf("expected closing ']', got %v", endTok)
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func decodeStrictJSON(data []byte, dst any, disallowUnknown bool) error {
	if err := validateJSONStrictTokens(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func (s *Store) saveLockedPlatform(dirFD int, lockID dirIdentity, reg RegistryFile) error {
	encoded, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal registry: %w", err)
	}
	encoded = append(encoded, '\n')
	if s.maxFileBytes > 0 && int64(len(encoded)) > s.maxFileBytes {
		return fmt.Errorf("%w: encoded registry size %d exceeds %d bytes", ErrRegistryTooLarge, len(encoded), s.maxFileBytes)
	}

	preRename := func() error {
		if s.hooks != nil && s.hooks.beforeRename != nil {
			s.hooks.beforeRename()
		}
		return s.verifyLockBeforeMutation(dirFD, lockID)
	}

	return writeAtomic(dirFD, s.dir, DefaultRegistryFilename, encoded, preRename, s.ops)
}

// writeAtomic performs:
//
//	write temporary file -> fsync temporary file -> close temporary file ->
//	pre-rename lock check -> rename -> fsync parent directory
//
// Any failure prior to rename removes the temporary file and preserves the prior
// registry.json. If parent-directory fsync fails AFTER rename succeeded, the new
// state is already present at registry.json on disk and ErrPostRenameDirSync is returned.
func writeAtomic(dirFD int, dirPath, targetName string, data []byte, preRename func() error, ops fileOps) error {
	tmpFile, tmpName, err := ops.createTemp(dirFD, dirPath)
	if err != nil {
		return fmt.Errorf("create temp registry file: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = ops.remove(dirFD, dirPath, tmpName)
		}
	}()

	if err := ops.writeAll(tmpFile, data); err != nil {
		_ = ops.closeFile(tmpFile)
		return fmt.Errorf("write temp registry file: %w", err)
	}
	if err := ops.syncFile(tmpFile); err != nil {
		_ = ops.closeFile(tmpFile)
		return fmt.Errorf("fsync temp registry file: %w", err)
	}
	if err := ops.closeFile(tmpFile); err != nil {
		return fmt.Errorf("close temp registry file: %w", err)
	}
	if preRename != nil {
		if err := preRename(); err != nil {
			return err
		}
	}
	if err := ops.rename(dirFD, dirPath, tmpName, targetName); err != nil {
		return fmt.Errorf("rename temp registry file: %w", err)
	}
	committed = true

	if err := ops.syncDir(dirFD, dirPath); err != nil {
		return fmt.Errorf("%w: %w", ErrPostRenameDirSync, err)
	}
	return nil
}

func isTempRegistryFileName(name string) bool {
	return strings.HasPrefix(name, tempFilePrefix) && strings.HasSuffix(name, tempFileSuffix)
}

func evaluateTempFileBytes(tmpName string, data []byte, exists bool, readErr error, liveReg RegistryFile, liveValid bool) (TempFileFinding, bool) {
	if readErr != nil {
		status := TempPreservedCorrupt
		if errors.Is(readErr, ErrSymlinkEscape) || errors.Is(readErr, ErrNotRegularFile) || errors.Is(readErr, ErrInsecurePermissions) {
			status = TempPreservedAmbiguous
		}
		return TempFileFinding{
			Name:   tmpName,
			Status: status,
			Reason: "unreadable or unsafe temp artifact preserved",
			Error:  readErr.Error(),
		}, false
	}
	if !exists {
		return TempFileFinding{
			Name:   tmpName,
			Status: TempPreservedIncomplete,
			Reason: "temp artifact vanished before read",
		}, false
	}

	tmpReg, decErr := validateRegistryBytes(data)
	if decErr != nil {
		status := TempPreservedCorrupt
		if len(bytes.TrimSpace(data)) == 0 {
			status = TempPreservedIncomplete
		}
		return TempFileFinding{
			Name:   tmpName,
			Status: status,
			Reason: "incomplete or invalid temp registry JSON preserved",
			Error:  decErr.Error(),
		}, false
	}

	status, reason := classifyTempSnapshot(tmpReg, liveReg, liveValid)
	return TempFileFinding{
		Name:   tmpName,
		Status: status,
		Reason: reason,
		Runs:   len(tmpReg.Runs),
	}, status == TempCleaned
}

func classifyTempSnapshot(tmpReg RegistryFile, liveReg RegistryFile, liveValid bool) (TempFileStatus, string) {
	if !liveValid {
		return TempPreservedAmbiguous, "cannot verify supersession without a valid live registry.json; preserved for inspection"
	}
	if len(tmpReg.Runs) == 0 {
		return TempPreservedAmbiguous, "empty snapshot not produced by Store; preserved for inspection"
	}
	// Schema v1 carries no monotonic commit sequence numbers, parent hashes, or
	// causal provenance metadata. Lifecycle-DAG reachability and timestamps alone
	// cannot prove that an uncommitted differing snapshot (for example, an
	// uncommitted QUARANTINED snapshot with RecoveryInfo at T1 vs live CLEANED
	// without it at T2 > T1, or any branching FAILED/STOPPING/CLEANED transition)
	// was superseded rather than bypassed. Preserve all differing snapshots and
	// unlink only exact replicas of the committed live registry.json.
	if tmpReg.Version != liveReg.Version || len(tmpReg.Runs) != len(liveReg.Runs) {
		return TempPreservedAmbiguous, "temp snapshot does not identically match live registry.json; schema v1 lacks causal commit provenance"
	}
	for runID, tmpRec := range tmpReg.Runs {
		liveRec, ok := liveReg.Runs[runID]
		if !ok {
			return TempPreservedAmbiguous, fmt.Sprintf("temp file contains run %q absent from live registry.json", runID)
		}
		if !runRecordsEqual(tmpRec, liveRec) {
			return TempPreservedAmbiguous, fmt.Sprintf("temp file run %q differs from live registry record; schema v1 cannot prove supersession", runID)
		}
	}
	return TempCleaned, "temp snapshot identically matches committed live registry.json"
}

func runRecordsEqual(a, b RunRecord) bool {
	if a.RunID != b.RunID || a.Status != b.Status || a.Error != b.Error {
		return false
	}
	if !a.CreatedAt.Equal(b.CreatedAt) || !a.UpdatedAt.Equal(b.UpdatedAt) {
		return false
	}
	if (a.Recovery == nil) != (b.Recovery == nil) {
		return false
	}
	if a.Recovery != nil {
		if a.Recovery.Reason != b.Recovery.Reason ||
			a.Recovery.QuarantineDir != b.Recovery.QuarantineDir ||
			a.Recovery.OperatorNote != b.Recovery.OperatorNote ||
			!a.Recovery.RecordedAt.Equal(b.Recovery.RecordedAt) {
			return false
		}
	}
	return true
}

func cloneRunRecord(rec RunRecord) RunRecord {
	cp := rec
	if rec.Recovery != nil {
		r := *rec.Recovery
		cp.Recovery = &r
	}
	return cp
}
