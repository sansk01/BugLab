//go:build linux

package cleanup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	atSymlinkNoFollow = 0x100
	atRemoveDir       = 0x200
	maxCleanDepth     = 64
	maxReadlinkBytes  = 4096
	dirReadBatchSize  = 512
)

func (c *Cleaner) pinBaseIdentityPlatform() error {
	fd, st, err := walkRootToDirFD(c.baseDir)
	if err != nil {
		return err
	}
	_ = syscall.Close(fd)
	c.pinnedID = &dirIdentity{dev: st.Dev, ino: st.Ino}
	return nil
}

func (c *Cleaner) openBaseDirFD() (int, syscall.Stat_t, error) {
	var empty syscall.Stat_t
	if c.pinnedID == nil {
		return -1, empty, fmt.Errorf("%w: base directory identity is not pinned", ErrInvalidBaseDir)
	}

	fd, st1, err := walkRootToDirFD(c.baseDir)
	if err != nil {
		return -1, empty, err
	}

	if st1.Dev != c.pinnedID.dev || st1.Ino != c.pinnedID.ino {
		_ = syscall.Close(fd)
		return -1, empty, fmt.Errorf("%w: expected dev=%d ino=%d, got dev=%d ino=%d",
			ErrBaseDirIdentityChanged, c.pinnedID.dev, c.pinnedID.ino, st1.Dev, st1.Ino)
	}

	if c.hooks != nil && c.hooks.beforeBaseVerify != nil {
		c.hooks.beforeBaseVerify()
	}

	verifyFD, st2, err := walkRootToDirFD(c.baseDir)
	if err != nil {
		_ = syscall.Close(fd)
		return -1, empty, err
	}
	_ = syscall.Close(verifyFD)

	if st2.Dev != st1.Dev || st2.Ino != st1.Ino {
		_ = syscall.Close(fd)
		return -1, empty, fmt.Errorf("%w: changed during validation", ErrBaseDirIdentityChanged)
	}

	return fd, st1, nil
}

func walkRootToDirFD(absPath string) (int, syscall.Stat_t, error) {
	var empty syscall.Stat_t
	if !strings.HasPrefix(absPath, "/") {
		return -1, empty, fmt.Errorf("%w: path %q is not absolute", ErrInvalidBaseDir, absPath)
	}

	curFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, empty, fmt.Errorf("%w: open filesystem root: %v", ErrInvalidBaseDir, err)
	}

	trimmed := strings.TrimPrefix(filepath.Clean(absPath), "/")
	if trimmed == "" {
		_ = syscall.Close(curFD)
		return -1, empty, fmt.Errorf("%w: filesystem root is not permitted", ErrInvalidBaseDir)
	}

	parts := strings.Split(trimmed, "/")
	for _, part := range parts {
		if !isSafeEntryName(part) {
			_ = syscall.Close(curFD)
			return -1, empty, fmt.Errorf("%w: unsafe base path component %q", ErrInvalidBaseDir, part)
		}

		nextFD, openErr := openDirNoFollow(curFD, part)
		if openErr != nil {
			if isSymlinkOpenError(curFD, part, openErr) {
				_ = syscall.Close(curFD)
				return -1, empty, fmt.Errorf("%w: base path component %q is a symlink", ErrSymlinkEscape, part)
			}
			_ = syscall.Close(curFD)
			return -1, empty, fmt.Errorf("%w: open base path component %q: %v", ErrInvalidBaseDir, part, openErr)
		}
		_ = syscall.Close(curFD)
		curFD = nextFD
	}

	var st syscall.Stat_t
	if err := syscall.Fstat(curFD, &st); err != nil {
		_ = syscall.Close(curFD)
		return -1, empty, fmt.Errorf("%w: stat base directory: %v", ErrInvalidBaseDir, err)
	}
	return curFD, st, nil
}

type dirReadBudget struct {
	limit     int
	remaining int
}

func newDirReadBudget(limit int) *dirReadBudget {
	if limit <= 0 {
		limit = DefaultMaxDirEntries
	}
	return &dirReadBudget{limit: limit, remaining: limit}
}

func (b *dirReadBudget) consume(n int, dirName string) error {
	if n > b.remaining {
		return fmt.Errorf("%w: reading directory %q exceeds limit of %d entries per operation", ErrTooManyEntries, dirName, b.limit)
	}
	b.remaining -= n
	return nil
}

type inspectedDir struct {
	fd         int
	dev        uint64
	ino        uint64
	entryNames []string
	children   map[string]*inspectedDir
}

func closeInspectedTree(node *inspectedDir) {
	if node == nil {
		return
	}
	for name, child := range node.children {
		closeInspectedTree(child)
		delete(node.children, name)
	}
	if node.fd >= 0 {
		_ = syscall.Close(node.fd)
		node.fd = -1
	}
}

func (c *Cleaner) cleanRunPlatform(runID string) (CleanupResult, error) {
	baseFD, baseStat, err := c.openBaseDirFD()
	if err != nil {
		return CleanupResult{}, err
	}
	defer syscall.Close(baseFD)

	runStat, err := fstatatNoFollow(baseFD, runID)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return CleanupResult{RunID: runID, Outcome: OutcomeNotFound}, nil
		}
		return CleanupResult{}, fmt.Errorf("inspect run entry %q: %w", runID, err)
	}

	entryType := runStat.Mode & syscall.S_IFMT
	if entryType == syscall.S_IFLNK {
		return CleanupResult{}, fmt.Errorf("%w: run entry %q is a symlink", ErrSymlinkEscape, runID)
	}
	if runStat.Dev != baseStat.Dev {
		return CleanupResult{}, fmt.Errorf("%w: run entry %q is on a different device", ErrAmbiguousMount, runID)
	}
	if entryType != syscall.S_IFDIR {
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, "expected run directory, found non-directory entry")
		if qErr != nil {
			return CleanupResult{}, qErr
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	// Open runFD once and retain both runFD and bounded inspected subdirectory FDs
	// across inspection and deletion so nested directories are not reopened by name.
	runFD, err := openDirNoFollow(baseFD, runID)
	if err != nil {
		if isSymlinkOpenError(baseFD, runID, err) {
			return CleanupResult{}, fmt.Errorf("%w: run entry %q became a symlink", ErrSymlinkEscape, runID)
		}
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, fmt.Sprintf("unable to open run directory safely: %v", err))
		if qErr != nil {
			return CleanupResult{}, qErr
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	rootNode := &inspectedDir{
		fd:       runFD,
		dev:      runStat.Dev,
		ino:      runStat.Ino,
		children: make(map[string]*inspectedDir),
	}
	defer closeInspectedTree(rootNode)

	var openedStat syscall.Stat_t
	if fErr := syscall.Fstat(runFD, &openedStat); fErr != nil || openedStat.Dev != runStat.Dev || openedStat.Ino != runStat.Ino {
		closeInspectedTree(rootNode)
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, "run directory identity changed while opening")
		if qErr != nil {
			return CleanupResult{}, qErr
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	// Share a single directory-entry read budget across inspection and deletion.
	opBudget := newDirReadBudget(c.maxDirEntries)
	retainedDirs := 0
	reason, inspectErr := inspectRunTree(
		runFD,
		rootNode,
		runID,
		"",
		runStat.Dev,
		0,
		opBudget,
		&retainedDirs,
		c.maxRetainedDirFDs,
		c.hooks,
	)
	if inspectErr != nil {
		closeInspectedTree(rootNode)
		return CleanupResult{}, inspectErr
	}
	if reason != "" {
		closeInspectedTree(rootNode)
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, reason)
		if qErr != nil {
			return CleanupResult{}, qErr
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	if c.hooks != nil && c.hooks.afterInspect != nil {
		c.hooks.afterInspect()
	}

	deletedAny := false
	delErr := deleteTreeAnchored(runFD, rootNode, runID, "", runStat.Dev, 0, opBudget, &deletedAny, c.hooks)
	closeInspectedTree(rootNode)
	if delErr != nil {
		if errors.Is(delErr, ErrTooManyEntries) {
			if !deletedAny {
				return CleanupResult{}, delErr
			}
			// Partial deletion occurred before exhausting the shared operation budget:
			// quarantine surviving artifacts instead of leaving a half-deleted run behind.
			qRec, qErr := c.quarantineEntryLinux(baseFD, runID, fmt.Sprintf("cleanup aborted after partial deletion: %v", delErr))
			if qErr != nil {
				return CleanupResult{}, fmt.Errorf("%w: partial cleanup followed by quarantine error: %v", delErr, qErr)
			}
			return CleanupResult{
				RunID:      runID,
				Outcome:    OutcomeQuarantined,
				Quarantine: &qRec,
			}, fmt.Errorf("%w: partial cleanup quarantined as %s", delErr, qRec.QuarantineID)
		}
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, fmt.Sprintf("deletion aborted due to ambiguous state: %v", delErr))
		if qErr != nil {
			return CleanupResult{}, fmt.Errorf("delete run %q (%v) and quarantine (%v)", runID, delErr, qErr)
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	curStat, err := fstatatNoFollow(baseFD, runID)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return CleanupResult{RunID: runID, Outcome: OutcomeCleaned}, nil
		}
		return CleanupResult{}, fmt.Errorf("revalidate run entry %q before rmdir: %w", runID, err)
	}
	if (curStat.Mode & syscall.S_IFMT) == syscall.S_IFLNK {
		return CleanupResult{}, fmt.Errorf("%w: run entry %q replaced with symlink before removal", ErrSymlinkEscape, runID)
	}
	if curStat.Dev != runStat.Dev || curStat.Ino != runStat.Ino {
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, "run directory identity changed before removal")
		if qErr != nil {
			return CleanupResult{}, qErr
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	if err := unlinkatDir(baseFD, runID); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return CleanupResult{RunID: runID, Outcome: OutcomeCleaned}, nil
		}
		qRec, qErr := c.quarantineEntryLinux(baseFD, runID, fmt.Sprintf("unable to unlink empty run directory: %v", err))
		if qErr != nil {
			return CleanupResult{}, qErr
		}
		return CleanupResult{
			RunID:      runID,
			Outcome:    OutcomeQuarantined,
			Quarantine: &qRec,
		}, nil
	}

	return CleanupResult{RunID: runID, Outcome: OutcomeCleaned}, nil
}

func inspectRunTree(
	runFD int,
	dirNode *inspectedDir,
	dirName, relDir string,
	expectedDev uint64,
	depth int,
	budget *dirReadBudget,
	retainedDirs *int,
	maxRetainedDirs int,
	hooks *cleanupHooks,
) (string, error) {
	if depth > maxCleanDepth {
		return "directory nesting exceeds safety limit", nil
	}

	entries, err := readDirEntriesFD(dirNode.fd, dirName, budget, hooks)
	if err != nil {
		if errors.Is(err, ErrTooManyEntries) {
			return "", err
		}
		return fmt.Sprintf("cannot read directory entries safely: %v", err), nil
	}

	dirNode.entryNames = make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !isSafeEntryName(name) {
			return fmt.Sprintf("invalid directory entry name %q", name), nil
		}
		dirNode.entryNames = append(dirNode.entryNames, name)

		st, err := fstatatNoFollow(dirNode.fd, name)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return fmt.Sprintf("directory mutated during inspection (%q vanished)", name), nil
			}
			return fmt.Sprintf("failed to lstat entry %q: %v", name, err), nil
		}

		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFREG, syscall.S_IFSOCK:
			// Regular files and domain sockets inside the run directory are expected.
		case syscall.S_IFDIR:
			if st.Dev != expectedDev {
				return fmt.Sprintf("subdirectory %q crosses filesystem boundary", name), nil
			}
			if maxRetainedDirs > 0 && *retainedDirs+1 > maxRetainedDirs {
				return fmt.Sprintf("subdirectory count exceeds safe FD retention limit (%d)", maxRetainedDirs), nil
			}
			childFD, err := openDirNoFollow(dirNode.fd, name)
			if err != nil {
				return fmt.Sprintf("cannot open subdirectory %q safely: %v", name, err), nil
			}
			var childStat syscall.Stat_t
			fErr := syscall.Fstat(childFD, &childStat)
			if fErr != nil || childStat.Dev != expectedDev || childStat.Ino != st.Ino {
				_ = syscall.Close(childFD)
				return fmt.Sprintf("subdirectory %q changed or crossed filesystem boundary", name), nil
			}

			childNode := &inspectedDir{
				fd:       childFD,
				dev:      childStat.Dev,
				ino:      childStat.Ino,
				children: make(map[string]*inspectedDir),
			}
			*retainedDirs++
			dirNode.children[name] = childNode

			childRel := name
			if relDir != "" {
				childRel = filepath.Join(relDir, name)
			}
			reason, subErr := inspectRunTree(
				runFD,
				childNode,
				name,
				childRel,
				expectedDev,
				depth+1,
				budget,
				retainedDirs,
				maxRetainedDirs,
				hooks,
			)
			if subErr != nil {
				return "", subErr
			}
			if reason != "" {
				return reason, nil
			}
		case syscall.S_IFLNK:
			target, err := readlinkAt(dirNode.fd, name)
			if err != nil {
				return fmt.Sprintf("cannot read symlink %q: %v", name, err), nil
			}
			if reason := checkSymlinkContainment(runFD, relDir, target); reason != "" {
				return fmt.Sprintf("symlink %q %s", name, reason), nil
			}
		default:
			return fmt.Sprintf("unexpected special file type at %q (mode %#o)", name, st.Mode&syscall.S_IFMT), nil
		}
	}

	return "", nil
}

func checkSymlinkContainment(runFD int, relDir, target string) string {
	if target == "" {
		return "has empty target"
	}
	if strings.HasPrefix(target, "/") {
		return "has absolute target outside run directory"
	}

	relTarget := filepath.Clean(filepath.Join(relDir, target))
	if relTarget == "." || relTarget == ".." || strings.HasPrefix(relTarget, ".."+string(filepath.Separator)) {
		return "escapes run directory"
	}

	parts := strings.Split(filepath.ToSlash(relTarget), "/")
	curFD := runFD
	var opened []int
	defer func() {
		for _, fd := range opened {
			_ = syscall.Close(fd)
		}
	}()

	for i, part := range parts {
		if !isSafeEntryName(part) {
			return "resolves through unsafe path component"
		}
		st, err := fstatatNoFollow(curFD, part)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				// Dangling link strictly within the run directory after verified non-symlink parents.
				return ""
			}
			return fmt.Sprintf("cannot verify target component %q: %v", part, err)
		}

		mode := st.Mode & syscall.S_IFMT
		if mode == syscall.S_IFLNK {
			return "points to another symlink (chained symlink disallowed)"
		}

		isLast := i == len(parts)-1
		if isLast {
			return ""
		}
		if mode != syscall.S_IFDIR {
			return "points through a non-directory component"
		}

		nextFD, err := openDirNoFollow(curFD, part)
		if err != nil {
			return fmt.Sprintf("cannot traverse target directory %q safely: %v", part, err)
		}
		opened = append(opened, nextFD)
		curFD = nextFD
	}

	return ""
}

func deleteTreeAnchored(
	runFD int,
	dirNode *inspectedDir,
	dirName, relDir string,
	expectedDev uint64,
	depth int,
	budget *dirReadBudget,
	deletedAny *bool,
	hooks *cleanupHooks,
) error {
	if depth > maxCleanDepth {
		return errors.New("directory depth exceeded during deletion")
	}

	for _, name := range dirNode.entryNames {
		if !isSafeEntryName(name) {
			return fmt.Errorf("unsafe entry name %q", name)
		}

		if hooks != nil && hooks.beforeEntryDelete != nil {
			hooks.beforeEntryDelete(name)
		}

		// Revalidate entry immediately before any destructive action.
		// POSIX lacks an atomic unlink-if-regular-and-contained-symlink syscall, so an
		// active writer could race between revalidation and Unlinkat/unlinkatDir.
		st, err := fstatatNoFollow(dirNode.fd, name)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				continue
			}
			return err
		}

		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFREG, syscall.S_IFSOCK:
			if err := syscall.Unlinkat(dirNode.fd, name); err != nil {
				if errors.Is(err, syscall.ENOENT) {
					continue
				}
				return err
			}
			*deletedAny = true
		case syscall.S_IFLNK:
			target, err := readlinkAt(dirNode.fd, name)
			if err != nil {
				return fmt.Errorf("cannot read symlink %q before unlink: %w", name, err)
			}
			if reason := checkSymlinkContainment(runFD, relDir, target); reason != "" {
				return fmt.Errorf("newly observed unsafe symlink %q %s", name, reason)
			}
			if err := syscall.Unlinkat(dirNode.fd, name); err != nil {
				if errors.Is(err, syscall.ENOENT) {
					continue
				}
				return err
			}
			*deletedAny = true
		case syscall.S_IFDIR:
			if st.Dev != expectedDev {
				return fmt.Errorf("subdirectory %q crosses filesystem boundary", name)
			}
			childNode, ok := dirNode.children[name]
			if !ok || childNode == nil || childNode.fd < 0 {
				return fmt.Errorf("unexpected subdirectory %q appeared during deletion", name)
			}
			if childNode.dev != expectedDev || childNode.ino != st.Ino {
				return fmt.Errorf("subdirectory %q identity changed between inspection and deletion", name)
			}

			childRel := name
			if relDir != "" {
				childRel = filepath.Join(relDir, name)
			}
			if subErr := deleteTreeAnchored(runFD, childNode, name, childRel, expectedDev, depth+1, budget, deletedAny, hooks); subErr != nil {
				return subErr
			}

			curStat, err := fstatatNoFollow(dirNode.fd, name)
			if err != nil {
				if errors.Is(err, syscall.ENOENT) {
					closeInspectedTree(childNode)
					delete(dirNode.children, name)
					continue
				}
				return err
			}
			if (curStat.Mode&syscall.S_IFMT) != syscall.S_IFDIR || curStat.Dev != childNode.dev || curStat.Ino != childNode.ino {
				return fmt.Errorf("subdirectory %q replaced before rmdir", name)
			}

			closeInspectedTree(childNode)
			delete(dirNode.children, name)
			if err := unlinkatDir(dirNode.fd, name); err != nil {
				if errors.Is(err, syscall.ENOENT) {
					continue
				}
				return err
			}
			*deletedAny = true
		default:
			return fmt.Errorf("unexpected special file %q during deletion", name)
		}
	}

	// Verify no unexpected new entries appeared inside this directory since inspection.
	// Reading an empty directory consumes 0 entries from the shared operation budget;
	// concurrently added entries consume remaining budget or trigger ErrTooManyEntries.
	remainingEntries, scanErr := readDirEntriesFD(dirNode.fd, dirName, budget, hooks)
	if scanErr != nil {
		return scanErr
	}
	if len(remainingEntries) > 0 {
		return fmt.Errorf("directory %q contains %d concurrently added entries after deletion", dirName, len(remainingEntries))
	}

	return nil
}

var errSimulatedCrash = errors.New("simulated crash during quarantine protocol")

// quarantineEntryLinux executes a crash-recoverable, lock-protected, FD-anchored move:
//  1. Under advisory .quarantine.lock: stat baseFD/runID for (dev, ino), write
//     <id>.json in QUARANTINE_PENDING via O_EXCL + renameat2(RENAME_NOREPLACE),
//     move baseFD/runID -> qFD/<id> via renameat2(RENAME_NOREPLACE), and fsync dirs.
//  2. Re-acquire .quarantine.lock for a full read-modify-write finalization that
//     refuses to overwrite newer reconciled/reviewed metadata decisions.
func (c *Cleaner) quarantineEntryLinux(baseFD int, runID, reason string) (QuarantineRecord, error) {
	qFD, err := ensureQuarantineDirLinux(baseFD)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer syscall.Close(qFD)

	pendingRec, err := c.allocateAndMoveToQuarantineLocked(qFD, baseFD, runID, reason)
	if err != nil {
		return QuarantineRecord{}, err
	}

	if c.hooks != nil && c.hooks.afterQuarantineMove != nil && c.hooks.afterQuarantineMove(pendingRec.QuarantineID) {
		return QuarantineRecord{}, errSimulatedCrash
	}
	if c.hooks != nil && c.hooks.beforeMetadataFinalize != nil {
		c.hooks.beforeMetadataFinalize(pendingRec.QuarantineID)
	}
	if c.hooks != nil && c.hooks.beforeMetadataReplace != nil {
		c.hooks.beforeMetadataReplace(pendingRec.QuarantineID + ".json")
	}

	return c.finalizePendingMetadataLocked(qFD, pendingRec)
}

func (c *Cleaner) allocateAndMoveToQuarantineLocked(qFD, baseFD int, runID, reason string) (QuarantineRecord, error) {
	unlock, err := acquireQuarantineLockWithHooks(qFD, c.hooks)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer unlock()

	srcStat, err := fstatatNoFollow(baseFD, runID)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("inspect entry %q before quarantine move: %w", runID, err)
	}
	nonce, err := randomClaimNonce()
	if err != nil {
		return QuarantineRecord{}, err
	}

	now := c.now().UTC()
	ts := now.Format("20060102T150405Z")

	for seq := 1; seq < 10000; seq++ {
		candidate := fmt.Sprintf("%s-%s-%03d", runID, ts, seq)
		_, errDir := fstatatNoFollow(qFD, candidate)
		_, errMeta := fstatatNoFollow(qFD, candidate+".json")
		if !errors.Is(errDir, syscall.ENOENT) || !errors.Is(errMeta, syscall.ENOENT) {
			continue
		}

		pendingRec := QuarantineRecord{
			QuarantineID:           candidate,
			RunID:                  runID,
			State:                  StatePending,
			Reason:                 reason,
			OriginalRelativePath:   runID,
			QuarantinedRelativeDir: filepath.ToSlash(filepath.Join(QuarantineDirName, candidate)),
			QuarantinedAt:          now,
			SourceDev:              srcStat.Dev,
			SourceIno:              srcStat.Ino,
			ClaimNonce:             nonce,
			RecoveryDecision:       DecisionHold,
		}

		metaName := candidate + ".json"
		if err := writeQuarantineJSONAtomicFD(qFD, metaName, pendingRec, true); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return QuarantineRecord{}, err
		}

		if c.hooks != nil && c.hooks.afterPendingMetadata != nil && c.hooks.afterPendingMetadata(candidate) {
			return QuarantineRecord{}, errSimulatedCrash
		}
		if c.hooks != nil && c.hooks.beforeMoveToQuarantine != nil {
			c.hooks.beforeMoveToQuarantine(candidate)
		}

		if err := renameat2NoReplace(baseFD, runID, qFD, candidate); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				if c.hooks != nil && c.hooks.afterMoveCollisionCrash != nil && c.hooks.afterMoveCollisionCrash(candidate) {
					return QuarantineRecord{}, errSimulatedCrash
				}
				if uErr := syscall.Unlinkat(qFD, metaName); uErr != nil && !errors.Is(uErr, syscall.ENOENT) {
					return QuarantineRecord{}, fmt.Errorf("remove collided pending metadata %q: %w", metaName, uErr)
				}
				if sErr := syscall.Fsync(qFD); sErr != nil {
					return QuarantineRecord{}, fmt.Errorf("fsync quarantine dir after collision cleanup: %w", sErr)
				}
				continue
			}
			if uErr := syscall.Unlinkat(qFD, metaName); uErr != nil && !errors.Is(uErr, syscall.ENOENT) {
				return QuarantineRecord{}, fmt.Errorf("move %q to quarantine %q (%v) and unlink pending metadata (%v)", runID, candidate, err, uErr)
			}
			_ = syscall.Fsync(qFD)
			return QuarantineRecord{}, fmt.Errorf("move %q to quarantine %q: %w", runID, candidate, err)
		}

		if err := syscall.Fsync(qFD); err != nil {
			return QuarantineRecord{}, fmt.Errorf("fsync quarantine directory after move: %w", err)
		}
		if err := syscall.Fsync(baseFD); err != nil {
			return QuarantineRecord{}, fmt.Errorf("fsync base directory after quarantine move: %w", err)
		}
		return pendingRec, nil
	}

	return QuarantineRecord{}, errors.New("exhausted unique quarantine identifiers")
}

func (c *Cleaner) finalizePendingMetadataLocked(qFD int, pendingRec QuarantineRecord) (QuarantineRecord, error) {
	unlock, err := acquireQuarantineLockWithHooks(qFD, c.hooks)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer unlock()

	metaName := pendingRec.QuarantineID + ".json"
	existing, readErr := readQuarantineSidecarStrict(qFD, metaName, c.hooks)
	if readErr != nil {
		return QuarantineRecord{}, readErr
	}

	if existing.RunID != pendingRec.RunID ||
		pendingRec.ClaimNonce == "" ||
		existing.ClaimNonce == "" ||
		existing.ClaimNonce != pendingRec.ClaimNonce {
		return QuarantineRecord{}, fmt.Errorf("%w: metadata %q missing or mismatched claim nonce or run ID", ErrQuarantineConflict, metaName)
	}

	if !CanTransitionQuarantineState(existing.State, StateCommitted) {
		return QuarantineRecord{}, fmt.Errorf("%w: invalid quarantine transition %s -> %s for %q",
			ErrQuarantineConflict, existing.State, StateCommitted, pendingRec.QuarantineID)
	}

	// Already committed (e.g., promoted by ReconcileQuarantine and possibly reviewed); preserve intact.
	if existing.State == StateCommitted {
		return existing, nil
	}

	// existing.State == StatePending: confirm the moved artifact identity before finalizing to QUARANTINED,
	// preserving any operator RecoveryDecision/RecoveryNote/ReviewedAt recorded in the interim.
	entryStat, entryErr := fstatatNoFollow(qFD, pendingRec.QuarantineID)
	if entryErr != nil {
		return QuarantineRecord{}, fmt.Errorf("%w: quarantined entry %q missing before finalization: %v",
			ErrQuarantineConflict, pendingRec.QuarantineID, entryErr)
	}
	if pendingRec.SourceIno != 0 && (entryStat.Dev != pendingRec.SourceDev || entryStat.Ino != pendingRec.SourceIno) {
		return QuarantineRecord{}, fmt.Errorf("%w: quarantined entry %q inode changed before finalization",
			ErrQuarantineConflict, pendingRec.QuarantineID)
	}

	committedRec := existing
	committedRec.State = StateCommitted
	if committedRec.RecoveryDecision == "" {
		committedRec.RecoveryDecision = DecisionHold
	}
	if err := writeQuarantineJSONAtomicFD(qFD, metaName, committedRec, false); err != nil {
		return QuarantineRecord{}, err
	}
	return committedRec, nil
}

func ensureQuarantineDirLinux(baseFD int) (int, error) {
	if err := mkdirAt(baseFD, QuarantineDirName, 0o700); err != nil && !errors.Is(err, syscall.EEXIST) {
		return -1, fmt.Errorf("create quarantine dir: %w", err)
	}
	qFD, err := openDirNoFollow(baseFD, QuarantineDirName)
	if err != nil {
		if isSymlinkOpenError(baseFD, QuarantineDirName, err) {
			return -1, fmt.Errorf("%w: quarantine directory is a symlink", ErrSymlinkEscape)
		}
		return -1, fmt.Errorf("open quarantine dir safely: %w", err)
	}
	return qFD, nil
}

func openExistingQuarantineDirLinux(baseFD int) (int, bool, error) {
	qFD, err := openDirNoFollow(baseFD, QuarantineDirName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return -1, false, nil
		}
		if isSymlinkOpenError(baseFD, QuarantineDirName, err) {
			return -1, false, fmt.Errorf("%w: quarantine directory is a symlink", ErrSymlinkEscape)
		}
		return -1, false, fmt.Errorf("open quarantine dir safely: %w", err)
	}
	return qFD, true, nil
}

// verifyQuarantineLockEntry checks that qFD/.quarantine.lock currently exists on disk
// as a regular file matching the (dev, ino) of the held lock FD.
func verifyQuarantineLockEntry(qFD int, expected dirIdentity) error {
	dirStat, lErr := fstatatNoFollow(qFD, quarantineLockName)
	if lErr != nil {
		if errors.Is(lErr, syscall.ENOENT) {
			return fmt.Errorf("%w: quarantine lockfile %q is missing", ErrQuarantineConflict, quarantineLockName)
		}
		return fmt.Errorf("verify quarantine lockfile %q: %w", quarantineLockName, lErr)
	}
	mode := dirStat.Mode & syscall.S_IFMT
	if mode == syscall.S_IFLNK {
		return fmt.Errorf("%w: quarantine lockfile replaced with symlink", ErrSymlinkEscape)
	}
	if mode != syscall.S_IFREG {
		return fmt.Errorf("%w: quarantine lockfile replaced with non-regular file (mode %#o)", ErrNotRegularFile, mode)
	}
	if dirStat.Dev != expected.dev || dirStat.Ino != expected.ino {
		return fmt.Errorf("%w: quarantine lockfile inode changed during operation", ErrQuarantineConflict)
	}
	return nil
}

func verifyLockDuringScan(qFD int, expected dirIdentity, entries []os.DirEntry) error {
	var sawLockFile bool
	for _, entry := range entries {
		if entry.Name() == quarantineLockName {
			sawLockFile = true
			break
		}
	}
	if !sawLockFile {
		return fmt.Errorf("%w: quarantine lockfile %q missing during directory scan", ErrQuarantineConflict, quarantineLockName)
	}
	return verifyQuarantineLockEntry(qFD, expected)
}

func acquireQuarantineLockWithHooks(qFD int, hooks *cleanupHooks) (func(), error) {
	unlock, _, err := acquireQuarantineLockChecked(qFD, hooks)
	return unlock, err
}

// acquireQuarantineLockChecked acquires an exclusive advisory flock(2) on
// qFD/.quarantine.lock opened via O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK (mode 0600),
// and verifies the locked FD still matches the canonical directory entry (dev, ino).
//
// Scope and limitation: advisory flock coordinates cooperating Cleaner processes
// across OS process boundaries. It does not restrain uncooperative local processes
// or privileged (root / CAP_SYS_ADMIN) actors modifying files directly.
func acquireQuarantineLockChecked(qFD int, hooks *cleanupHooks) (func(), dirIdentity, error) {
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		lockFD, err := syscall.Openat(
			qFD,
			quarantineLockName,
			syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK,
			0o600,
		)
		if err != nil {
			if isSymlinkOpenError(qFD, quarantineLockName, err) {
				return nil, dirIdentity{}, fmt.Errorf("%w: quarantine lockfile is a symlink", ErrSymlinkEscape)
			}
			if errors.Is(err, syscall.ENXIO) {
				return nil, dirIdentity{}, fmt.Errorf("%w: quarantine lockfile %q is a non-regular file", ErrNotRegularFile, quarantineLockName)
			}
			return nil, dirIdentity{}, fmt.Errorf("open quarantine lockfile safely: %w", err)
		}

		var fdStat syscall.Stat_t
		if fErr := syscall.Fstat(lockFD, &fdStat); fErr != nil || (fdStat.Mode&syscall.S_IFMT) != syscall.S_IFREG {
			_ = syscall.Close(lockFD)
			if fErr != nil {
				return nil, dirIdentity{}, fmt.Errorf("stat quarantine lockfile: %w", fErr)
			}
			return nil, dirIdentity{}, fmt.Errorf("%w: quarantine lockfile %q is not a regular file", ErrNotRegularFile, quarantineLockName)
		}
		fdID := dirIdentity{dev: fdStat.Dev, ino: fdStat.Ino}

		for {
			err = syscall.Flock(lockFD, syscall.LOCK_EX)
			if err == nil {
				break
			}
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			_ = syscall.Close(lockFD)
			return nil, dirIdentity{}, fmt.Errorf("acquire quarantine lock: %w", err)
		}

		if hooks != nil && hooks.beforeLockVerify != nil {
			hooks.beforeLockVerify()
		}

		if vErr := verifyQuarantineLockEntry(qFD, fdID); vErr != nil {
			_ = syscall.Flock(lockFD, syscall.LOCK_UN)
			_ = syscall.Close(lockFD)
			if errors.Is(vErr, ErrQuarantineConflict) {
				continue
			}
			return nil, dirIdentity{}, vErr
		}

		if hooks != nil && hooks.afterLockAcquire != nil {
			hooks.afterLockAcquire()
		}

		return func() {
			_ = syscall.Flock(lockFD, syscall.LOCK_UN)
			_ = syscall.Close(lockFD)
		}, fdID, nil
	}

	return nil, dirIdentity{}, fmt.Errorf("%w: quarantine lockfile %q replaced repeatedly during acquisition", ErrQuarantineConflict, quarantineLockName)
}

func (c *Cleaner) listQuarantinedPlatform() ([]QuarantineRecord, error) {
	baseFD, _, err := c.openBaseDirFD()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(baseFD)

	qFD, exists, err := openExistingQuarantineDirLinux(baseFD)
	if err != nil || !exists {
		return nil, err
	}
	defer syscall.Close(qFD)

	unlock, lockID, err := acquireQuarantineLockChecked(qFD, c.hooks)
	if err != nil {
		return nil, err
	}
	defer unlock()

	entries, err := readDirEntriesFD(qFD, QuarantineDirName, newDirReadBudget(c.maxDirEntries), c.hooks)
	if err != nil {
		if errors.Is(err, ErrTooManyEntries) {
			return nil, err
		}
		return nil, fmt.Errorf("read quarantine entries: %w", err)
	}

	// Abort listing if lockfile integrity was compromised during or after lock acquisition.
	if err := verifyLockDuringScan(qFD, lockID, entries); err != nil {
		return nil, err
	}

	seenMeta := make(map[string]bool)
	collidedForeignDirs := make(map[string]bool)
	var out []QuarantineRecord
	var tempNames []string

	for _, entry := range entries {
		name := entry.Name()
		if name == quarantineLockName {
			continue
		}
		if isTempMetaName(name) {
			tempNames = append(tempNames, name)
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}

		qID := strings.TrimSuffix(name, ".json")
		seenMeta[qID] = true

		rec, corruptRec, ok := readSidecarOrCorrupt(qFD, name, c.now(), c.hooks)
		if !ok {
			out = append(out, corruptRec)
			continue
		}
		if rec.State == StatePending {
			if entryStat, entryErr := fstatatNoFollow(qFD, rec.QuarantineID); entryErr == nil {
				if rec.ConflictNote != "" || pendingEntryCollisionMismatch(baseFD, rec, entryStat) != "" {
					rec.QuarantinedRelativeDir = ""
					collidedForeignDirs[rec.QuarantineID] = true
				}
			}
		}
		out = append(out, rec)
	}

	if err := verifyQuarantineLockEntry(qFD, lockID); err != nil {
		return nil, err
	}

	for _, entry := range entries {
		name := entry.Name()
		if name == quarantineLockName || isTempMetaName(name) || strings.HasSuffix(name, ".json") || !isSafeEntryName(name) {
			continue
		}
		if seenMeta[name] {
			if collidedForeignDirs[name] {
				st, sErr := fstatatNoFollow(qFD, name)
				observedAt := c.now()
				if sErr == nil {
					observedAt = statModTime(st)
				}
				out = append(out, makeForeignCollisionOrphanRecord(name, observedAt, "foreign directory occupies collided pending quarantine slot"))
			}
			continue
		}
		st, err := fstatatNoFollow(qFD, name)
		observedAt := c.now()
		if err == nil {
			observedAt = statModTime(st)
		}
		out = append(out, makeOrphanRecord(name, observedAt))
	}

	for _, tmpName := range tempNames {
		rec, _, inspectErr := inspectOrCleanTempLeftover(qFD, tmpName, nil, false, c.now(), c.hooks, nil)
		if inspectErr != nil {
			return nil, inspectErr
		}
		if rec != nil {
			out = append(out, *rec)
		}
	}

	// Re-verify lock identity before returning so we never emit a listing
	// collected while the lockfile was missing, replaced, or compromised.
	if err := verifyQuarantineLockEntry(qFD, lockID); err != nil {
		return nil, err
	}

	sortQuarantineRecords(out)
	return out, nil
}

func (c *Cleaner) reconcileQuarantinePlatform() (ReconcileReport, error) {
	var report ReconcileReport

	baseFD, _, err := c.openBaseDirFD()
	if err != nil {
		return report, err
	}
	defer syscall.Close(baseFD)

	qFD, exists, err := openExistingQuarantineDirLinux(baseFD)
	if err != nil || !exists {
		return report, err
	}
	defer syscall.Close(qFD)

	unlock, lockID, err := acquireQuarantineLockChecked(qFD, c.hooks)
	if err != nil {
		return report, err
	}
	defer unlock()

	entries, err := readDirEntriesFD(qFD, QuarantineDirName, newDirReadBudget(c.maxDirEntries), c.hooks)
	if err != nil {
		if errors.Is(err, ErrTooManyEntries) {
			return report, err
		}
		return report, fmt.Errorf("read quarantine entries: %w", err)
	}

	// Abort reconciliation before any Pass 1/2/3 write if lockfile integrity was
	// compromised during or after lock acquisition.
	if err := verifyLockDuringScan(qFD, lockID, entries); err != nil {
		return ReconcileReport{}, err
	}

	seenMeta := make(map[string]bool)
	collidedForeignDirs := make(map[string]bool)
	validByID := make(map[string]QuarantineRecord)
	var tempNames []string

	// Pass 1: Process metadata sidecars and reconcile pending records.
	for _, entry := range entries {
		name := entry.Name()
		if name == quarantineLockName {
			continue
		}
		if isTempMetaName(name) {
			tempNames = append(tempNames, name)
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}

		qID := strings.TrimSuffix(name, ".json")
		seenMeta[qID] = true

		rec, corruptRec, ok := readSidecarOrCorrupt(qFD, name, c.now(), c.hooks)
		if !ok {
			report.Corrupt = append(report.Corrupt, corruptRec)
			continue
		}
		if rec.State == StateTempLeftover {
			report.TempLeftovers = append(report.TempLeftovers, rec)
			continue
		}

		if rec.State == StatePending {
			entryStat, entryErr := fstatatNoFollow(qFD, rec.QuarantineID)
			if entryErr == nil {
				mismatchReason := rec.ConflictNote
				if mismatchReason == "" {
					mismatchReason = pendingEntryCollisionMismatch(baseFD, rec, entryStat)
				}
				if mismatchReason != "" {
					collidedForeignDirs[rec.QuarantineID] = true
					changed := rec.QuarantinedRelativeDir != "" || rec.ConflictNote == "" || rec.RecoveryDecision == "" || rec.RecoveryNote == ""
					rec.QuarantinedRelativeDir = ""
					if rec.RecoveryDecision == "" {
						rec.RecoveryDecision = DecisionHold
					}
					if rec.ConflictNote == "" {
						rec.ConflictNote = mismatchReason
					}
					if rec.RecoveryNote == "" {
						rec.RecoveryNote = mismatchReason
					}
					if changed {
						if lErr := verifyQuarantineLockEntry(qFD, lockID); lErr != nil {
							return ReconcileReport{}, lErr
						}
						if wErr := writeQuarantineJSONAtomicFD(qFD, name, rec, false); wErr != nil {
							return report, wErr
						}
					}
					validByID[rec.QuarantineID] = rec
					report.Incomplete = append(report.Incomplete, rec)
					continue
				}

				rec.State = StateCommitted
				if rec.RecoveryDecision == "" {
					rec.RecoveryDecision = DecisionHold
				}
				if rec.RecoveryNote == "" {
					rec.RecoveryNote = "reconciled from pending quarantine after directory move"
				}
				if lErr := verifyQuarantineLockEntry(qFD, lockID); lErr != nil {
					return ReconcileReport{}, lErr
				}
				if wErr := writeQuarantineJSONAtomicFD(qFD, name, rec, false); wErr != nil {
					return report, wErr
				}
				validByID[rec.QuarantineID] = rec
				report.Reconciled = append(report.Reconciled, rec)
				continue
			}

			if errors.Is(entryErr, syscall.ENOENT) {
				if rec.RecoveryDecision == "" {
					rec.RecoveryDecision = DecisionHold
				}
				if rec.RecoveryNote == "" {
					rec.RecoveryNote = "pending quarantine metadata without moved directory; inspect base directory"
					if lErr := verifyQuarantineLockEntry(qFD, lockID); lErr != nil {
						return ReconcileReport{}, lErr
					}
					if wErr := writeQuarantineJSONAtomicFD(qFD, name, rec, false); wErr != nil {
						return report, wErr
					}
				}
				validByID[rec.QuarantineID] = rec
				report.Incomplete = append(report.Incomplete, rec)
				continue
			}
			return report, fmt.Errorf("inspect pending quarantine entry %q: %w", rec.QuarantineID, entryErr)
		}

		validByID[rec.QuarantineID] = rec
		report.Valid = append(report.Valid, rec)
	}

	if err := verifyQuarantineLockEntry(qFD, lockID); err != nil {
		return ReconcileReport{}, err
	}

	// Pass 2: Reconcile orphan quarantine entries idempotently and surface foreign collision dirs.
	for _, entry := range entries {
		name := entry.Name()
		if name == quarantineLockName || isTempMetaName(name) || strings.HasSuffix(name, ".json") || !isSafeEntryName(name) {
			continue
		}
		if seenMeta[name] {
			if collidedForeignDirs[name] {
				st, sErr := fstatatNoFollow(qFD, name)
				observedAt := c.now()
				if sErr == nil {
					observedAt = statModTime(st)
				}
				report.Orphaned = append(report.Orphaned, makeForeignCollisionOrphanRecord(name, observedAt, "foreign directory occupies collided pending quarantine slot"))
			}
			continue
		}

		st, err := fstatatNoFollow(qFD, name)
		observedAt := c.now()
		if err == nil {
			observedAt = statModTime(st)
		}
		orphanRec := makeOrphanRecord(name, observedAt)
		metaName := name + ".json"

		if c.hooks != nil && c.hooks.beforeOrphanSidecarWrite != nil {
			c.hooks.beforeOrphanSidecarWrite(metaName)
		}
		if lErr := verifyQuarantineLockEntry(qFD, lockID); lErr != nil {
			return ReconcileReport{}, lErr
		}

		wErr := writeQuarantineJSONAtomicFD(qFD, metaName, orphanRec, true)
		if wErr != nil {
			if errors.Is(wErr, syscall.EEXIST) {
				// Another reconciler created the metadata sidecar first: keep it untouched and recover idempotently.
				existing, corruptRec, ok := readSidecarOrCorrupt(qFD, metaName, c.now(), c.hooks)
				if ok {
					validByID[existing.QuarantineID] = existing
					report.Valid = append(report.Valid, existing)
				} else {
					report.Corrupt = append(report.Corrupt, corruptRec)
				}
				continue
			}
			return report, fmt.Errorf("persist orphan quarantine metadata for %q: %w", name, wErr)
		}

		validByID[orphanRec.QuarantineID] = orphanRec
		report.Orphaned = append(report.Orphaned, orphanRec)
	}

	if err := verifyQuarantineLockEntry(qFD, lockID); err != nil {
		return ReconcileReport{}, err
	}

	// Pass 3: Explicitly inspect .quarantine-meta-*.tmp leftovers; remove only verified superseded files.
	verifyBeforeUnlink := func() error {
		return verifyQuarantineLockEntry(qFD, lockID)
	}
	for _, tmpName := range tempNames {
		rec, cleaned, tmpErr := inspectOrCleanTempLeftover(qFD, tmpName, validByID, true, c.now(), c.hooks, verifyBeforeUnlink)
		if tmpErr != nil {
			return ReconcileReport{}, tmpErr
		}
		if cleaned {
			report.CleanedTempLeftovers = append(report.CleanedTempLeftovers, tmpName)
			continue
		}
		if rec != nil {
			report.TempLeftovers = append(report.TempLeftovers, *rec)
		}
	}

	sortQuarantineRecords(report.Valid)
	sortQuarantineRecords(report.Reconciled)
	sortQuarantineRecords(report.Incomplete)
	sortQuarantineRecords(report.Orphaned)
	sortQuarantineRecords(report.Corrupt)
	sortQuarantineRecords(report.TempLeftovers)
	return report, nil
}

func pendingEntryCollisionMismatch(baseFD int, rec QuarantineRecord, qEntryStat syscall.Stat_t) string {
	if rec.SourceIno != 0 && (qEntryStat.Dev != rec.SourceDev || qEntryStat.Ino != rec.SourceIno) {
		return "pending quarantine collision: existing quarantine entry inode does not match source run entry"
	}
	if rec.OriginalRelativePath != "" {
		origStat, origErr := fstatatNoFollow(baseFD, rec.OriginalRelativePath)
		if origErr == nil {
			if rec.SourceIno == 0 || (origStat.Dev == rec.SourceDev && origStat.Ino == rec.SourceIno) {
				return "pending quarantine collision: original run entry is still unmoved in base directory"
			}
		}
	}
	return ""
}

func inspectOrCleanTempLeftover(
	qFD int,
	tmpName string,
	validByID map[string]QuarantineRecord,
	allowDelete bool,
	observedAt time.Time,
	hooks *cleanupHooks,
	verifyBeforeUnlink func() error,
) (*QuarantineRecord, bool, error) {
	st, err := fstatatNoFollow(qFD, tmpName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		rec := makeTempLeftoverRecord(tmpName, nil, err, observedAt)
		return &rec, false, nil
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		rec := makeTempLeftoverRecord(tmpName, nil, fmt.Errorf("%w: temp artifact is not a regular file", ErrNotRegularFile), statModTime(st))
		return &rec, false, nil
	}

	if hooks != nil && hooks.beforeMetadataRead != nil {
		hooks.beforeMetadataRead(tmpName)
	}
	data, readErr := readRegularFileAt(qFD, tmpName)
	if readErr != nil {
		rec := makeTempLeftoverRecord(tmpName, nil, readErr, statModTime(st))
		return &rec, false, nil
	}
	decoded, decErr := decodeQuarantineRecord(data)
	if decErr != nil {
		rec := makeTempLeftoverRecord(tmpName, nil, decErr, statModTime(st))
		return &rec, false, nil
	}

	if allowDelete && validByID != nil {
		if existing, ok := validByID[decoded.QuarantineID]; ok && isTempSupersededByCommitted(decoded, existing) {
			if verifyBeforeUnlink != nil {
				if vErr := verifyBeforeUnlink(); vErr != nil {
					return nil, false, vErr
				}
			}
			if uErr := syscall.Unlinkat(qFD, tmpName); uErr != nil && !errors.Is(uErr, syscall.ENOENT) {
				return nil, false, fmt.Errorf("remove superseded temp metadata %q: %w", tmpName, uErr)
			}
			if sErr := syscall.Fsync(qFD); sErr != nil {
				return nil, false, fmt.Errorf("fsync quarantine dir after removing %q: %w", tmpName, sErr)
			}
			return nil, true, nil
		}
	}

	rec := makeTempLeftoverRecord(tmpName, &decoded, nil, statModTime(st))
	return &rec, false, nil
}

func isTempSupersededByCommitted(tmpRec, existing QuarantineRecord) bool {
	if existing.State != StateCommitted {
		return false
	}
	if tmpRec.QuarantineID == "" || existing.QuarantineID != tmpRec.QuarantineID {
		return false
	}
	if existing.RunID == "" || tmpRec.RunID == "" || existing.RunID != tmpRec.RunID {
		return false
	}
	if tmpRec.ClaimNonce == "" || existing.ClaimNonce == "" || tmpRec.ClaimNonce != existing.ClaimNonce {
		return false
	}
	if tmpRec.State != StatePending && tmpRec.State != StateCommitted {
		return false
	}
	if tmpRec.ReviewedAt != nil {
		if existing.ReviewedAt == nil {
			return false
		}
		if tmpRec.ReviewedAt.After(*existing.ReviewedAt) {
			return false
		}
		if tmpRec.ReviewedAt.Equal(*existing.ReviewedAt) &&
			(tmpRec.RecoveryDecision != existing.RecoveryDecision || tmpRec.RecoveryNote != existing.RecoveryNote) {
			return false
		}
	}
	if tmpRec.RecoveryDecision != "" && tmpRec.RecoveryDecision != DecisionHold && tmpRec.RecoveryDecision != existing.RecoveryDecision {
		return false
	}
	return true
}

func readSidecarOrCorrupt(qFD int, metaName string, now time.Time, hooks *cleanupHooks) (QuarantineRecord, QuarantineRecord, bool) {
	st, err := fstatatNoFollow(qFD, metaName)
	if err != nil {
		return QuarantineRecord{}, makeCorruptRecord(metaName, err, now), false
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		return QuarantineRecord{}, makeCorruptRecord(metaName, fmt.Errorf("%w: metadata is not a regular file", ErrNotRegularFile), statModTime(st)), false
	}
	if hooks != nil && hooks.beforeMetadataRead != nil {
		hooks.beforeMetadataRead(metaName)
	}
	data, err := readRegularFileAt(qFD, metaName)
	if err != nil {
		return QuarantineRecord{}, makeCorruptRecord(metaName, err, statModTime(st)), false
	}
	rec, err := decodeQuarantineRecord(data)
	if err != nil {
		return QuarantineRecord{}, makeCorruptRecord(metaName, err, statModTime(st)), false
	}
	return rec, QuarantineRecord{}, true
}

func readQuarantineSidecarStrict(qFD int, metaName string, hooks *cleanupHooks) (QuarantineRecord, error) {
	st, err := fstatatNoFollow(qFD, metaName)
	if err != nil {
		return QuarantineRecord{}, err
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFLNK {
			return QuarantineRecord{}, fmt.Errorf("%w: metadata %q is a symlink", ErrSymlinkEscape, metaName)
		}
		return QuarantineRecord{}, fmt.Errorf("%w: metadata %q is not a regular file", ErrNotRegularFile, metaName)
	}
	if hooks != nil && hooks.beforeMetadataRead != nil {
		hooks.beforeMetadataRead(metaName)
	}
	data, err := readRegularFileAt(qFD, metaName)
	if err != nil {
		return QuarantineRecord{}, err
	}
	return decodeQuarantineRecord(data)
}

func (c *Cleaner) recordRecoveryDecisionPlatform(quarantineID string, decision RecoveryDecision, note string) (QuarantineRecord, error) {
	baseFD, _, err := c.openBaseDirFD()
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer syscall.Close(baseFD)

	qFD, exists, err := openExistingQuarantineDirLinux(baseFD)
	if err != nil {
		return QuarantineRecord{}, err
	}
	if !exists {
		return QuarantineRecord{}, ErrQuarantineNotFound
	}
	defer syscall.Close(qFD)

	unlock, err := acquireQuarantineLockWithHooks(qFD, c.hooks)
	if err != nil {
		return QuarantineRecord{}, err
	}
	defer unlock()

	if c.hooks != nil && c.hooks.beforeDecisionWrite != nil {
		c.hooks.beforeDecisionWrite(quarantineID)
	}

	metaName := quarantineID + ".json"
	st, err := fstatatNoFollow(qFD, metaName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			entryStat, orphanErr := fstatatNoFollow(qFD, quarantineID)
			if orphanErr != nil {
				if errors.Is(orphanErr, syscall.ENOENT) {
					return QuarantineRecord{}, ErrQuarantineNotFound
				}
				return QuarantineRecord{}, orphanErr
			}
			if decision != DecisionHold {
				return QuarantineRecord{}, fmt.Errorf("%w: unreconciled orphan %q requires ReconcileQuarantine before %s", ErrInvalidRecoveryDecision, quarantineID, decision)
			}
			now := c.now().UTC()
			orphanRec := makeOrphanRecord(quarantineID, statModTime(entryStat))
			orphanRec.RecoveryDecision = decision
			orphanRec.RecoveryNote = note
			orphanRec.ReviewedAt = &now
			wErr := writeQuarantineJSONAtomicFD(qFD, metaName, orphanRec, true)
			if wErr == nil {
				return orphanRec, nil
			}
			if !errors.Is(wErr, syscall.EEXIST) {
				return QuarantineRecord{}, wErr
			}
			st, err = fstatatNoFollow(qFD, metaName)
			if err != nil {
				return QuarantineRecord{}, err
			}
		} else {
			return QuarantineRecord{}, err
		}
	}

	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFLNK {
			return QuarantineRecord{}, fmt.Errorf("%w: metadata %q is a symlink", ErrSymlinkEscape, metaName)
		}
		return QuarantineRecord{}, fmt.Errorf("%w: metadata %q is not a regular file", ErrInvalidRecoveryDecision, metaName)
	}

	if c.hooks != nil && c.hooks.beforeMetadataRead != nil {
		c.hooks.beforeMetadataRead(metaName)
	}
	data, err := readRegularFileAt(qFD, metaName)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("%w: unreadable corrupt quarantine metadata %q: %v", ErrInvalidRecoveryDecision, metaName, err)
	}
	rec, err := decodeQuarantineRecord(data)
	if err != nil {
		return QuarantineRecord{}, fmt.Errorf("%w: corrupt quarantine metadata %q: %v", ErrInvalidRecoveryDecision, metaName, err)
	}

	if rec.State == StateCorrupt || rec.State == StateTempLeftover || rec.CorruptMetadata {
		return QuarantineRecord{}, fmt.Errorf("%w: cannot record recovery decision on %s entry %q", ErrInvalidRecoveryDecision, rec.State, quarantineID)
	}
	if rec.State == StatePending || rec.ConflictNote != "" {
		if decision != DecisionHold {
			return QuarantineRecord{}, fmt.Errorf("%w: entry %q is unresolved (%s) and cannot receive %s", ErrInvalidRecoveryDecision, quarantineID, rec.State, decision)
		}
	}
	if decision != DecisionHold {
		if _, entryErr := fstatatNoFollow(qFD, quarantineID); entryErr != nil {
			if errors.Is(entryErr, syscall.ENOENT) {
				return QuarantineRecord{}, fmt.Errorf("%w: quarantined entry %q is missing on disk; cannot record %s", ErrInvalidRecoveryDecision, quarantineID, decision)
			}
			return QuarantineRecord{}, entryErr
		}
	}

	now := c.now().UTC()
	rec.RecoveryDecision = decision
	rec.RecoveryNote = note
	rec.ReviewedAt = &now

	if err := writeQuarantineJSONAtomicFD(qFD, metaName, rec, false); err != nil {
		return QuarantineRecord{}, err
	}
	return rec, nil
}

// writeQuarantineJSONAtomicFD performs an FD-anchored atomic metadata write.
// When noReplace is false, callers must hold acquireQuarantineLock(qFD); an
// uncooperative process outside flock could still race between fstatatNoFollow
// and syscall.Renameat, though renameat(2) itself does not follow a target symlink.
func writeQuarantineJSONAtomicFD(qFD int, metaName string, rec QuarantineRecord, noReplace bool) error {
	encoded, err := marshalQuarantineRecord(rec)
	if err != nil {
		return err
	}

	tmpName, err := randomTempMetaName()
	if err != nil {
		return err
	}

	tmpFD, err := syscall.Openat(qFD, tmpName, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create quarantine metadata temp file: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = syscall.Unlinkat(qFD, tmpName)
		}
	}()

	if err := writeAllFD(tmpFD, encoded); err != nil {
		_ = syscall.Close(tmpFD)
		return fmt.Errorf("write quarantine metadata: %w", err)
	}
	if err := syscall.Fsync(tmpFD); err != nil {
		_ = syscall.Close(tmpFD)
		return fmt.Errorf("fsync quarantine metadata: %w", err)
	}
	if err := syscall.Close(tmpFD); err != nil {
		return fmt.Errorf("close quarantine metadata: %w", err)
	}

	if noReplace {
		if err := renameat2NoReplace(qFD, tmpName, qFD, metaName); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				return err
			}
			return fmt.Errorf("no-replace rename quarantine metadata: %w", err)
		}
	} else {
		st, err := fstatatNoFollow(qFD, metaName)
		if err == nil && (st.Mode&syscall.S_IFMT) != syscall.S_IFREG {
			return fmt.Errorf("%w: metadata %q is not a regular file", ErrSymlinkEscape, metaName)
		}
		if err != nil && !errors.Is(err, syscall.ENOENT) {
			return fmt.Errorf("inspect target metadata %q: %w", metaName, err)
		}
		if err := syscall.Renameat(qFD, tmpName, qFD, metaName); err != nil {
			return fmt.Errorf("rename quarantine metadata: %w", err)
		}
	}
	committed = true

	if err := syscall.Fsync(qFD); err != nil {
		return fmt.Errorf("fsync quarantine dir: %w", err)
	}
	return nil
}

func randomTempMetaName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate temp metadata name: %w", err)
	}
	return ".quarantine-meta-" + hex.EncodeToString(b[:]) + ".tmp", nil
}

func randomClaimNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate quarantine claim nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func writeAllFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := syscall.Write(fd, data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func statModTime(st syscall.Stat_t) time.Time {
	return time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC()
}

func openDirNoFollow(parentFD int, name string) (int, error) {
	return syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
}

func isSymlinkOpenError(parentFD int, name string, openErr error) bool {
	if errors.Is(openErr, syscall.ELOOP) {
		return true
	}
	if errors.Is(openErr, syscall.ENOTDIR) {
		st, statErr := fstatatNoFollow(parentFD, name)
		if statErr == nil && (st.Mode&syscall.S_IFMT) == syscall.S_IFLNK {
			return true
		}
	}
	return false
}

func readDirEntriesFD(dirFD int, name string, budget *dirReadBudget, hooks *cleanupHooks) ([]os.DirEntry, error) {
	dupRaw, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(dirFD), uintptr(syscall.F_DUPFD_CLOEXEC), 0)
	if errno != 0 {
		return nil, errno
	}
	dupFD := int(dupRaw)

	if _, seekErr := syscall.Seek(dupFD, 0, io.SeekStart); seekErr != nil {
		_ = syscall.Close(dupFD)
		return nil, seekErr
	}

	if hooks != nil && hooks.whileReadingDir != nil {
		hooks.whileReadingDir()
	}

	f := os.NewFile(uintptr(dupFD), name)
	var all []os.DirEntry
	for {
		batchLimit := dirReadBatchSize
		if budget != nil {
			avail := budget.remaining + 1
			if avail < batchLimit {
				batchLimit = avail
			}
			if batchLimit < 1 {
				batchLimit = 1
			}
		}

		chunk, readErr := f.ReadDir(batchLimit)
		if len(chunk) > 0 {
			if budget != nil {
				if err := budget.consume(len(chunk), name); err != nil {
					_ = f.Close()
					return nil, err
				}
			}
			all = append(all, chunk...)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			_ = f.Close()
			return nil, readErr
		}
	}
	if closeErr := f.Close(); closeErr != nil {
		return nil, closeErr
	}
	return all, nil
}

func readRegularFileAt(dirFD int, name string) ([]byte, error) {
	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if isSymlinkOpenError(dirFD, name, err) {
			return nil, fmt.Errorf("%w: %q is a symlink", ErrSymlinkEscape, name)
		}
		if errors.Is(err, syscall.ENXIO) {
			return nil, fmt.Errorf("%w: %q cannot be opened as a regular file", ErrNotRegularFile, name)
		}
		return nil, err
	}

	var st syscall.Stat_t
	if fErr := syscall.Fstat(fd, &st); fErr != nil {
		_ = syscall.Close(fd)
		return nil, fErr
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		if (st.Mode & syscall.S_IFMT) == syscall.S_IFLNK {
			return nil, fmt.Errorf("%w: %q is a symlink", ErrSymlinkEscape, name)
		}
		return nil, fmt.Errorf("%w: %q is not a regular file (mode %#o)", ErrNotRegularFile, name, st.Mode&syscall.S_IFMT)
	}

	f := os.NewFile(uintptr(fd), name)
	defer f.Close()

	const maxMetaBytes = 1024 * 1024
	buf := make([]byte, 0, 512)
	chunk := make([]byte, 4096)
	for {
		n, readErr := f.Read(chunk)
		if n > 0 {
			if len(buf)+n > maxMetaBytes {
				return nil, errors.New("quarantine metadata exceeds 1 MiB safety limit")
			}
			buf = append(buf, chunk[:n]...)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return buf, nil
			}
			return nil, readErr
		}
	}
}

func isSafeEntryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsRune(name, '/') && !strings.ContainsRune(name, 0)
}

func fstatatNoFollow(dirFD int, name string) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return st, err
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_NEWFSTATAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&st)),
		uintptr(atSymlinkNoFollow),
		0,
		0,
	)
	if errno != 0 {
		return st, errno
	}
	return st, nil
}

func readlinkAt(dirFD int, name string) (string, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return "", err
	}
	buf := make([]byte, maxReadlinkBytes)
	n, _, errno := syscall.Syscall6(
		syscall.SYS_READLINKAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
		0,
	)
	if errno != 0 {
		return "", errno
	}
	if int(n) >= len(buf) {
		return "", fmt.Errorf("%w: symlink target exceeds %d bytes", ErrSymlinkEscape, maxReadlinkBytes)
	}
	return string(buf[:n]), nil
}

func unlinkatDir(dirFD int, name string) error {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_UNLINKAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(atRemoveDir),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func mkdirAt(dirFD int, name string, mode uint32) error {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_MKDIRAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(mode),
	)
	if errno != 0 {
		return errno
	}
	return nil
}
