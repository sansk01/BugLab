//go:build linux

package cleanup

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"buglab/firecracker-poc/internal/safety"
)

func setupBaseAndOutside(t *testing.T) (baseDir string, outsideDir string, outsideFile string) {
	t.Helper()

	root := t.TempDir()
	baseDir = filepath.Join(root, "jail-base")
	outsideDir = filepath.Join(root, "outside")

	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatalf("MkdirAll baseDir error: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("MkdirAll outsideDir error: %v", err)
	}

	outsideFile = filepath.Join(outsideDir, "important.txt")
	if err := os.WriteFile(outsideFile, []byte("do-not-delete-me"), 0o600); err != nil {
		t.Fatalf("WriteFile outsideFile error: %v", err)
	}
	return baseDir, outsideDir, outsideFile
}

func assertOutsideUntouched(t *testing.T, outsideFile string) {
	t.Helper()

	got, err := os.ReadFile(outsideFile)
	if err != nil {
		t.Fatalf("expected outside file %q to exist, err = %v", outsideFile, err)
	}
	if !bytes.Equal(got, []byte("do-not-delete-me")) {
		t.Fatalf("outside file content changed: got %q", got)
	}
}

func TestCleanupNormalAndIdempotentCalledTwice(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-normal-01")
	subDir := filepath.Join(runDir, "run")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll runDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "rootfs.ext4"), []byte("image"), 0o600); err != nil {
		t.Fatalf("WriteFile rootfs error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "serial.log"), []byte("BOOT_OK"), 0o600); err != nil {
		t.Fatalf("WriteFile serial.log error: %v", err)
	}

	// Include a Unix domain socket like Firecracker's run/api.sock.
	sockPath := filepath.Join(subDir, "api.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix error: %v", err)
	}
	_ = ln.Close()

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	first, err := cleaner.CleanRun("run-normal-01")
	if err != nil {
		t.Fatalf("first CleanRun error: %v", err)
	}
	if first.Outcome != OutcomeCleaned {
		t.Fatalf("first Outcome = %s, want %s", first.Outcome, OutcomeCleaned)
	}
	if _, err := os.Lstat(runDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runDir still exists after cleanup: %v", err)
	}

	// Calling cleanup twice must succeed idempotently.
	second, err := cleaner.CleanRun("run-normal-01")
	if err != nil {
		t.Fatalf("second CleanRun error: %v", err)
	}
	if second.Outcome != OutcomeNotFound {
		t.Fatalf("second Outcome = %s, want %s", second.Outcome, OutcomeNotFound)
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestCleanupMissingRunDirectory(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	res, err := cleaner.CleanRun("run-never-existed")
	if err != nil {
		t.Fatalf("CleanRun missing error: %v", err)
	}
	if res.Outcome != OutcomeNotFound {
		t.Fatalf("Outcome = %s, want %s", res.Outcome, OutcomeNotFound)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestCleanupRejectsPathTraversalAndBaseDirectoryItself(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	sentinel := filepath.Join(baseDir, "keep-sentinel")
	if err := os.MkdirAll(sentinel, 0o700); err != nil {
		t.Fatalf("MkdirAll sentinel error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	baseTargets := []string{"", ".", baseDir}
	for _, target := range baseTargets {
		if _, err := cleaner.CleanRun(target); !errors.Is(err, ErrBaseDirTarget) {
			t.Fatalf("CleanRun(%q) error = %v, want %v", target, err, ErrBaseDirTarget)
		}
	}

	traversals := []string{"..", "../outside", "run/../outside", "a/b", `a\b`, "run\x001", QuarantineDirName}
	for _, target := range traversals {
		if _, err := cleaner.CleanRun(target); !errors.Is(err, safety.ErrInvalidRunIDChar) {
			t.Fatalf("CleanRun(%q) error = %v, want %v", target, err, safety.ErrInvalidRunIDChar)
		}
	}

	if _, err := os.Stat(baseDir); err != nil {
		t.Fatalf("baseDir must remain intact: %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("sentinel inside baseDir must remain intact: %v", err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestCleanupSymlinkPointingOutsideBase(t *testing.T) {
	t.Parallel()

	baseDir, outsideDir, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Case 1: top-level run path is itself a symlink pointing outside baseDir.
	topEscape := filepath.Join(baseDir, "run-top-escape")
	if err := os.Symlink(outsideDir, topEscape); err != nil {
		t.Fatalf("Symlink topEscape error: %v", err)
	}
	if _, err := cleaner.CleanRun("run-top-escape"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("CleanRun top-level symlink error = %v, want %v", err, ErrSymlinkEscape)
	}
	assertOutsideUntouched(t, outsideFile)

	// Case 2: real run dir contains a nested symlink pointing outside baseDir.
	nestedRun := filepath.Join(baseDir, "run-nested-escape")
	if err := os.MkdirAll(nestedRun, 0o700); err != nil {
		t.Fatalf("MkdirAll nestedRun error: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(nestedRun, "escape-link")); err != nil {
		t.Fatalf("Symlink nested escape error: %v", err)
	}

	res, err := cleaner.CleanRun("run-nested-escape")
	if err != nil {
		t.Fatalf("CleanRun nested external symlink error: %v", err)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected QUARANTINED outcome, got %+v", res)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestCleanupSymlinkPointingInsideBase(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	victimDir := filepath.Join(baseDir, "victim-run")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatalf("MkdirAll victimDir error: %v", err)
	}
	victimFile := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimFile, []byte("victim-data"), 0o600); err != nil {
		t.Fatalf("WriteFile victimFile error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Case 1: top-level symlink aliasing another directory inside baseDir.
	topAlias := filepath.Join(baseDir, "run-top-alias")
	if err := os.Symlink(victimDir, topAlias); err != nil {
		t.Fatalf("Symlink topAlias error: %v", err)
	}
	if _, err := cleaner.CleanRun("run-top-alias"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("CleanRun top-level inside symlink error = %v, want %v", err, ErrSymlinkEscape)
	}

	// Case 2: nested symlink inside run-cross pointing across to victimDir (still inside baseDir).
	crossRun := filepath.Join(baseDir, "run-cross")
	if err := os.MkdirAll(crossRun, 0o700); err != nil {
		t.Fatalf("MkdirAll crossRun error: %v", err)
	}
	if err := os.Symlink(filepath.Join("..", "victim-run", "keep.txt"), filepath.Join(crossRun, "sibling-link")); err != nil {
		t.Fatalf("Symlink sibling-link error: %v", err)
	}
	resCross, err := cleaner.CleanRun("run-cross")
	if err != nil {
		t.Fatalf("CleanRun run-cross error: %v", err)
	}
	if resCross.Outcome != OutcomeQuarantined {
		t.Fatalf("run-cross Outcome = %s, want %s", resCross.Outcome, OutcomeQuarantined)
	}

	// Case 3: nested single-hop symlink strictly inside the same run directory is safely unlinked without following.
	sameRun := filepath.Join(baseDir, "run-same")
	subDir := filepath.Join(sameRun, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll subDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "target.txt"), []byte("same-run-data"), 0o600); err != nil {
		t.Fatalf("WriteFile target.txt error: %v", err)
	}
	if err := os.Symlink(filepath.Join("sub", "target.txt"), filepath.Join(sameRun, "internal-link")); err != nil {
		t.Fatalf("Symlink internal-link error: %v", err)
	}
	resSame, err := cleaner.CleanRun("run-same")
	if err != nil {
		t.Fatalf("CleanRun run-same error: %v", err)
	}
	if resSame.Outcome != OutcomeCleaned {
		t.Fatalf("run-same Outcome = %s, want %s", resSame.Outcome, OutcomeCleaned)
	}

	gotVictim, err := os.ReadFile(victimFile)
	if err != nil {
		t.Fatalf("victimFile should remain intact: %v", err)
	}
	if !bytes.Equal(gotVictim, []byte("victim-data")) {
		t.Fatalf("victimFile mutated: got %q", gotVictim)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestCleanupQuarantinesAmbiguousDirectoryStates(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Ambiguous Case 1: regular file where run directory was expected.
	fileTarget := filepath.Join(baseDir, "run-unexpected-file")
	if err := os.WriteFile(fileTarget, []byte("ambiguous-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile ambiguous error: %v", err)
	}
	resFile, err := cleaner.CleanRun("run-unexpected-file")
	if err != nil {
		t.Fatalf("CleanRun unexpected file error: %v", err)
	}
	if resFile.Outcome != OutcomeQuarantined || resFile.Quarantine == nil {
		t.Fatalf("expected QUARANTINED for non-directory, got %+v", resFile)
	}
	quarantinedFile := filepath.Join(baseDir, filepath.FromSlash(resFile.Quarantine.QuarantinedRelativeDir))
	data, err := os.ReadFile(quarantinedFile)
	if err != nil || !bytes.Equal(data, []byte("ambiguous-payload")) {
		t.Fatalf("quarantined file was not preserved: data=%q err=%v", data, err)
	}

	// Ambiguous Case 2: FIFO (named pipe) inside run directory.
	fifoRun := filepath.Join(baseDir, "run-with-fifo")
	if err := os.MkdirAll(fifoRun, 0o700); err != nil {
		t.Fatalf("MkdirAll fifoRun error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoRun, "ambiguous.pipe"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}
	resFIFO, err := cleaner.CleanRun("run-with-fifo")
	if err != nil {
		t.Fatalf("CleanRun fifo error: %v", err)
	}
	if resFIFO.Outcome != OutcomeQuarantined || resFIFO.Quarantine == nil {
		t.Fatalf("expected QUARANTINED for FIFO run dir, got %+v", resFIFO)
	}

	// Ambiguous Case 3: unreadable 0000 subdirectory inside run directory (when running unprivileged).
	if os.Geteuid() != 0 {
		lockedRun := filepath.Join(baseDir, "run-unreadable")
		lockedSub := filepath.Join(lockedRun, "locked")
		if err := os.MkdirAll(lockedSub, 0o700); err != nil {
			t.Fatalf("MkdirAll lockedSub error: %v", err)
		}
		if err := os.Chmod(lockedSub, 0o000); err != nil {
			t.Fatalf("Chmod 0000 error: %v", err)
		}
		resLocked, err := cleaner.CleanRun("run-unreadable")
		if err != nil {
			_ = os.Chmod(lockedSub, 0o700)
			t.Fatalf("CleanRun unreadable dir error: %v", err)
		}
		if resLocked.Outcome != OutcomeQuarantined || resLocked.Quarantine == nil {
			_ = os.Chmod(lockedSub, 0o700)
			t.Fatalf("expected QUARANTINED for unreadable subdir, got %+v", resLocked)
		}
		quarantinedLockedSub := filepath.Join(baseDir, filepath.FromSlash(resLocked.Quarantine.QuarantinedRelativeDir), "locked")
		t.Cleanup(func() {
			_ = os.Chmod(quarantinedLockedSub, 0o700)
		})
	}

	records, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined error: %v", err)
	}
	if len(records) < 2 {
		t.Fatalf("expected at least 2 quarantined records, got %d", len(records))
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestQuarantineDoesNotOverwriteAndExplicitRecovery(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	fixedNow := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Trigger two collisions with the same runID and same timestamp.
	if err := os.WriteFile(filepath.Join(baseDir, "run-collide"), []byte("first-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile first collision error: %v", err)
	}
	res1, err := cleaner.CleanRun("run-collide")
	if err != nil {
		t.Fatalf("first CleanRun error: %v", err)
	}
	if res1.Outcome != OutcomeQuarantined || res1.Quarantine == nil {
		t.Fatalf("expected QUARANTINED first collision, got %+v", res1)
	}

	if err := os.WriteFile(filepath.Join(baseDir, "run-collide"), []byte("second-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile second collision error: %v", err)
	}
	res2, err := cleaner.CleanRun("run-collide")
	if err != nil {
		t.Fatalf("second CleanRun error: %v", err)
	}
	if res2.Outcome != OutcomeQuarantined || res2.Quarantine == nil {
		t.Fatalf("expected QUARANTINED second collision, got %+v", res2)
	}

	if res1.Quarantine.QuarantineID == res2.Quarantine.QuarantineID {
		t.Fatalf("quarantine IDs collided: %s", res1.Quarantine.QuarantineID)
	}

	got1, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(res1.Quarantine.QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(got1, []byte("first-payload")) {
		t.Fatalf("first quarantine entry was overwritten or missing: %q, err=%v", got1, err)
	}
	got2, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(res2.Quarantine.QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(got2, []byte("second-payload")) {
		t.Fatalf("second quarantine entry missing: %q, err=%v", got2, err)
	}

	// Explicit recovery decision updates metadata without deleting quarantined artifact.
	reviewed, err := cleaner.RecordRecoveryDecision(
		res1.Quarantine.QuarantineID,
		DecisionHold,
		"awaiting operator inspection",
	)
	if err != nil {
		t.Fatalf("RecordRecoveryDecision error: %v", err)
	}
	if reviewed.RecoveryDecision != DecisionHold || reviewed.ReviewedAt == nil {
		t.Fatalf("unexpected reviewed record: %+v", reviewed)
	}

	got1StillThere, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(res1.Quarantine.QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(got1StillThere, []byte("first-payload")) {
		t.Fatalf("quarantined entry should not be auto-deleted on recovery decision: %v", err)
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningCrashAfterPendingMetadataBeforeMove(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-crash-pending")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll runDir error: %v", err)
	}
	payloadPath := filepath.Join(runDir, "data.txt")
	if err := os.WriteFile(payloadPath, []byte("keep-unmoved"), 0o600); err != nil {
		t.Fatalf("WriteFile payload error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(runDir, "trigger.pipe"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}

	fixedNow := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	var pendingID string
	cleaner.hooks = &cleanupHooks{
		afterPendingMetadata: func(qID string) bool {
			pendingID = qID
			return true
		},
	}

	if _, err := cleaner.CleanRun("run-crash-pending"); !errors.Is(err, errSimulatedCrash) {
		t.Fatalf("expected simulated crash error, got %v", err)
	}
	cleaner.hooks = nil

	// Original run directory must remain untouched (never auto-deleted).
	gotPayload, err := os.ReadFile(payloadPath)
	if err != nil || !bytes.Equal(gotPayload, []byte("keep-unmoved")) {
		t.Fatalf("unmoved run data lost or modified: %q, err=%v", gotPayload, err)
	}

	listed, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined error: %v", err)
	}
	if len(listed) != 1 || listed[0].QuarantineID != pendingID || listed[0].State != StatePending || listed[0].RecoveryDecision != DecisionHold {
		t.Fatalf("expected discoverable QUARANTINE_PENDING/HOLD record, got %+v", listed)
	}

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Incomplete) != 1 || report.Incomplete[0].QuarantineID != pendingID || report.Incomplete[0].RecoveryDecision != DecisionHold {
		t.Fatalf("expected 1 incomplete pending record, got %+v", report)
	}

	// Subsequent CleanRun must advance to -002 without overwriting -001.json.
	res, err := cleaner.CleanRun("run-crash-pending")
	if err != nil {
		t.Fatalf("retry CleanRun error: %v", err)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil || res.Quarantine.QuarantineID == pendingID {
		t.Fatalf("expected non-colliding second quarantine ID, got %+v", res)
	}
	if _, err := os.Stat(filepath.Join(baseDir, QuarantineDirName, pendingID+".json")); err != nil {
		t.Fatalf("pending metadata sidecar should still be preserved: %v", err)
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningCrashAfterMoveBeforeFinalMetadata(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-crash-moved")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll runDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "evidence.txt"), []byte("moved-before-crash"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(runDir, "trigger.pipe"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}

	fixedNow := time.Date(2026, 12, 3, 11, 5, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	var movedID string
	cleaner.hooks = &cleanupHooks{
		afterQuarantineMove: func(qID string) bool {
			movedID = qID
			return true
		},
	}

	if _, err := cleaner.CleanRun("run-crash-moved"); !errors.Is(err, errSimulatedCrash) {
		t.Fatalf("expected simulated crash error, got %v", err)
	}
	cleaner.hooks = nil

	if _, err := os.Lstat(runDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runDir should have been moved into quarantine: %v", err)
	}

	listed, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined error: %v", err)
	}
	if len(listed) != 1 || listed[0].QuarantineID != movedID || listed[0].State != StatePending || listed[0].RecoveryDecision != DecisionHold {
		t.Fatalf("expected discoverable pending moved record, got %+v", listed)
	}

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Reconciled) != 1 || report.Reconciled[0].State != StateCommitted || report.Reconciled[0].RecoveryDecision != DecisionHold {
		t.Fatalf("expected promoted QUARANTINED/HOLD record, got %+v", report)
	}

	gotEvidence, err := os.ReadFile(filepath.Join(baseDir, QuarantineDirName, movedID, "evidence.txt"))
	if err != nil || !bytes.Equal(gotEvidence, []byte("moved-before-crash")) {
		t.Fatalf("moved quarantine evidence lost: %q, err=%v", gotEvidence, err)
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningOrphanQuarantineDiscoveryAndReconciliation(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	qID := "run-orphan-20261203T111000Z-001"
	orphanDir := filepath.Join(baseDir, QuarantineDirName, qID)
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("MkdirAll orphanDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "trace.log"), []byte("orphan-trace"), 0o600); err != nil {
		t.Fatalf("WriteFile trace error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	listed, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined error: %v", err)
	}
	if len(listed) != 1 || listed[0].QuarantineID != qID || listed[0].RunID != "run-orphan" || listed[0].State != StateOrphaned || listed[0].RecoveryDecision != DecisionHold {
		t.Fatalf("expected discovered orphan record with HOLD, got %+v", listed)
	}

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Orphaned) != 1 || report.Orphaned[0].QuarantineID != qID || report.Orphaned[0].RecoveryDecision != DecisionHold {
		t.Fatalf("expected 1 reconciled orphan record, got %+v", report)
	}

	gotTrace, err := os.ReadFile(filepath.Join(orphanDir, "trace.log"))
	if err != nil || !bytes.Equal(gotTrace, []byte("orphan-trace")) {
		t.Fatalf("orphan directory data altered or deleted: %q, err=%v", gotTrace, err)
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningCorruptSidecarDoesNotHideValidEntries(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	fixedNow := time.Date(2026, 12, 3, 11, 15, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	if err := os.WriteFile(filepath.Join(baseDir, "run-valid"), []byte("valid-quarantine-data"), 0o600); err != nil {
		t.Fatalf("WriteFile run-valid error: %v", err)
	}
	res, err := cleaner.CleanRun("run-valid")
	if err != nil || res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected valid quarantine entry, got res=%+v err=%v", res, err)
	}

	qDir := filepath.Join(baseDir, QuarantineDirName)
	corruptContent := []byte(`{"quarantineId": "bad-entry", "broken":`)
	corruptPath := filepath.Join(qDir, "bad-entry.json")
	if err := os.WriteFile(corruptPath, corruptContent, 0o600); err != nil {
		t.Fatalf("WriteFile corrupt sidecar error: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(qDir, "sym-sidecar.json")); err != nil {
		t.Fatalf("Symlink sidecar error: %v", err)
	}

	listed, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined should not fail on corrupt sidecar: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("expected 3 records (1 valid, 2 corrupt), got %d: %+v", len(listed), listed)
	}

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Valid) != 1 || report.Valid[0].QuarantineID != res.Quarantine.QuarantineID {
		t.Fatalf("expected valid entry preserved, got %+v", report.Valid)
	}
	if len(report.Corrupt) != 2 {
		t.Fatalf("expected 2 corrupt records, got %+v", report.Corrupt)
	}
	for _, cRec := range report.Corrupt {
		if !cRec.CorruptMetadata || cRec.RecoveryDecision != DecisionHold {
			t.Fatalf("corrupt record missing HOLD/CorruptMetadata flag: %+v", cRec)
		}
	}

	afterCorrupt, err := os.ReadFile(corruptPath)
	if err != nil || !bytes.Equal(afterCorrupt, corruptContent) {
		t.Fatalf("corrupt sidecar was altered: %q, err=%v", afterCorrupt, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningConcurrentModificationDuringCleanup(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-concurrent-mod")
	subDir := filepath.Join(runDir, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll subDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "safe.txt"), []byte("safe"), 0o600); err != nil {
		t.Fatalf("WriteFile safe.txt error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	inspected := make(chan struct{})
	resume := make(chan struct{})
	cleaner.hooks = &cleanupHooks{
		afterInspect: func() {
			close(inspected)
			<-resume
		},
	}

	var res CleanupResult
	var cleanErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, cleanErr = cleaner.CleanRun("run-concurrent-mod")
	}()

	<-inspected
	// Plant an unexpected special file after inspection passed, before deletion begins.
	if err := syscall.Mkfifo(filepath.Join(subDir, "late.pipe"), 0o600); err != nil {
		close(resume)
		t.Fatalf("Mkfifo late.pipe error: %v", err)
	}
	close(resume)
	<-done

	if cleanErr != nil {
		t.Fatalf("CleanRun error = %v", cleanErr)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected QUARANTINED when FIFO planted mid-cleanup, got %+v", res)
	}
	qPipe := filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir), "sub", "late.pipe")
	if _, err := os.Lstat(qPipe); err != nil {
		t.Fatalf("expected late.pipe preserved inside quarantine: %v", err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningNewlyPlantedEscapingSymlinkDuringCleanup(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-late-symlink")
	subDir := filepath.Join(runDir, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll subDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "first.txt"), []byte("first"), 0o600); err != nil {
		t.Fatalf("WriteFile first.txt error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "inner.txt"), []byte("inner"), 0o600); err != nil {
		t.Fatalf("WriteFile inner.txt error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	inspected := make(chan struct{})
	resume := make(chan struct{})
	cleaner.hooks = &cleanupHooks{
		afterInspect: func() {
			close(inspected)
			<-resume
		},
	}

	var res CleanupResult
	var cleanErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, cleanErr = cleaner.CleanRun("run-late-symlink")
	}()

	<-inspected
	lateLink := filepath.Join(subDir, "late-escape")
	if err := os.Symlink(outsideFile, lateLink); err != nil {
		close(resume)
		t.Fatalf("Symlink late-escape error: %v", err)
	}
	close(resume)
	<-done

	if cleanErr != nil {
		t.Fatalf("CleanRun error: %v", cleanErr)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("newly planted escaping symlink must abort cleanup and quarantine, got %+v", res)
	}

	qLink := filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir), "sub", "late-escape")
	target, err := os.Readlink(qLink)
	if err != nil || target != outsideFile {
		t.Fatalf("escaping symlink should be preserved in quarantine rather than silently deleted: target=%q err=%v", target, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHelperQuarantineCollisionWorker(t *testing.T) {
	if os.Getenv("BUGLAB_TEST_COLLISION_WORKER") != "1" {
		return
	}
	baseDir := os.Getenv("BUGLAB_TEST_BASE_DIR")
	runID := os.Getenv("BUGLAB_TEST_RUN_ID")
	fixedUnix := int64(1796299200)
	fixedNow := time.Unix(fixedUnix, 0).UTC()

	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("worker NewCleaner error: %v", err)
	}
	res, err := cleaner.CleanRun(runID)
	if err != nil {
		t.Fatalf("worker CleanRun error: %v", err)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("worker expected QUARANTINED, got %+v", res)
	}
}

func TestHardeningCrossProcessQuarantineCollision(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	fixedNow := time.Unix(1796299200, 0).UTC()

	// Part 1: Deterministic hook race simulating external process occupying directory before renameat2.
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	if err := os.WriteFile(filepath.Join(baseDir, "run-xproc"), []byte("process-b-data"), 0o600); err != nil {
		t.Fatalf("WriteFile run-xproc error: %v", err)
	}

	var collidedID string
	var once sync.Once
	cleaner.hooks = &cleanupHooks{
		beforeMoveToQuarantine: func(candidate string) {
			once.Do(func() {
				collidedID = candidate
				extDir := filepath.Join(baseDir, QuarantineDirName, candidate)
				if mkErr := os.MkdirAll(extDir, 0o700); mkErr != nil {
					t.Errorf("external mkdir error: %v", mkErr)
					return
				}
				if wErr := os.WriteFile(filepath.Join(extDir, "winner.txt"), []byte("process-a-winner"), 0o600); wErr != nil {
					t.Errorf("external write error: %v", wErr)
				}
			})
		},
	}

	res, err := cleaner.CleanRun("run-xproc")
	if err != nil {
		t.Fatalf("CleanRun with collision error: %v", err)
	}
	cleaner.hooks = nil

	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected QUARANTINED outcome, got %+v", res)
	}
	if res.Quarantine.QuarantineID == collidedID {
		t.Fatalf("expected renameat2(RENAME_NOREPLACE) to avoid overwriting %s", collidedID)
	}

	gotWinner, err := os.ReadFile(filepath.Join(baseDir, QuarantineDirName, collidedID, "winner.txt"))
	if err != nil || !bytes.Equal(gotWinner, []byte("process-a-winner")) {
		t.Fatalf("collided directory overwritten or lost: %q, err=%v", gotWinner, err)
	}

	// Part 2: Real separate OS process quarantine collision against existing entries at identical timestamp.
	if err := os.WriteFile(filepath.Join(baseDir, "run-xproc"), []byte("child-proc-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile child run-xproc error: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperQuarantineCollisionWorker$")
	cmd.Env = append(os.Environ(),
		"BUGLAB_TEST_COLLISION_WORKER=1",
		"BUGLAB_TEST_BASE_DIR="+baseDir,
		"BUGLAB_TEST_RUN_ID=run-xproc",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child worker failed: %v\noutput:\n%s", err, out)
	}

	gotParent, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(gotParent, []byte("process-b-data")) {
		t.Fatalf("parent quarantine entry damaged: %q, err=%v", gotParent, err)
	}
	entries, err := os.ReadDir(filepath.Join(baseDir, QuarantineDirName))
	if err != nil {
		t.Fatalf("ReadDir quarantine error: %v", err)
	}
	var payloadFound bool
	for _, e := range entries {
		if e.Name() == collidedID || e.Name() == res.Quarantine.QuarantineID || filepath.Ext(e.Name()) == ".json" {
			continue
		}
		b, rErr := os.ReadFile(filepath.Join(baseDir, QuarantineDirName, e.Name()))
		if rErr == nil && bytes.Equal(b, []byte("child-proc-payload")) {
			payloadFound = true
		}
	}
	if !payloadFound {
		t.Fatal("child process quarantine entry missing or overwritten")
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestHardeningQuarantineMetadataPathReplacementAttempt(t *testing.T) {
	t.Parallel()

	baseDir, outsideDir, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Case 1: replace <quarantineID>.json with a symlink before finalization.
	if err := os.WriteFile(filepath.Join(baseDir, "run-meta-swap"), []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	cleaner.hooks = &cleanupHooks{
		beforeMetadataReplace: func(metaName string) {
			metaPath := filepath.Join(baseDir, QuarantineDirName, metaName)
			_ = os.Remove(metaPath)
			_ = os.Symlink(outsideFile, metaPath)
		},
	}
	if _, err := cleaner.CleanRun("run-meta-swap"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape when metadata path replaced with symlink, got %v", err)
	}
	cleaner.hooks = nil
	assertOutsideUntouched(t, outsideFile)

	// Case 2: replace existing metadata sidecar with symlink before RecordRecoveryDecision.
	if err := os.WriteFile(filepath.Join(baseDir, "run-meta-rec"), []byte("payload2"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	res, err := cleaner.CleanRun("run-meta-rec")
	if err != nil || res.Quarantine == nil {
		t.Fatalf("CleanRun error: %v", err)
	}
	recMetaPath := filepath.Join(baseDir, QuarantineDirName, res.Quarantine.QuarantineID+".json")
	if err := os.Remove(recMetaPath); err != nil {
		t.Fatalf("Remove recMetaPath error: %v", err)
	}
	if err := os.Symlink(outsideFile, recMetaPath); err != nil {
		t.Fatalf("Symlink recMetaPath error: %v", err)
	}
	if _, err := cleaner.RecordRecoveryDecision(res.Quarantine.QuarantineID, DecisionFalsePositive, "should fail"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("RecordRecoveryDecision on symlinked metadata error = %v, want %v", err, ErrSymlinkEscape)
	}
	assertOutsideUntouched(t, outsideFile)

	// Case 3: symlinked .quarantine directory itself rejected safely.
	symBase, _, symOutsideFile := setupBaseAndOutside(t)
	if err := os.Symlink(outsideDir, filepath.Join(symBase, QuarantineDirName)); err != nil {
		t.Fatalf("Symlink .quarantine error: %v", err)
	}
	symCleaner, err := NewCleaner(symBase)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}
	if _, err := symCleaner.ListQuarantined(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("ListQuarantined on symlinked .quarantine error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := symCleaner.ReconcileQuarantine(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("ReconcileQuarantine on symlinked .quarantine error = %v, want %v", err, ErrSymlinkEscape)
	}
	assertOutsideUntouched(t, symOutsideFile)
}

func TestHardeningSymlinkedBaseDirAndIdentityChange(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	realBase := filepath.Join(root, "real-base")
	symBase := filepath.Join(root, "sym-base")
	if err := os.MkdirAll(filepath.Join(realBase, "run-01"), 0o700); err != nil {
		t.Fatalf("MkdirAll realBase error: %v", err)
	}
	if err := os.Symlink(realBase, symBase); err != nil {
		t.Fatalf("Symlink symBase error: %v", err)
	}

	// Construction itself must fail explicitly on a symlinked base directory.
	if _, err := NewCleaner(symBase); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("NewCleaner(symBase) error = %v, want %v", err, ErrSymlinkEscape)
	}

	// Runtime replacement of a previously real base directory with a symlink must also be rejected.
	runtimeBase := filepath.Join(root, "runtime-base")
	if err := os.MkdirAll(runtimeBase, 0o700); err != nil {
		t.Fatalf("MkdirAll runtimeBase error: %v", err)
	}
	symCleaner, err := NewCleaner(runtimeBase)
	if err != nil {
		t.Fatalf("NewCleaner(runtimeBase) error: %v", err)
	}
	if err := os.RemoveAll(runtimeBase); err != nil {
		t.Fatalf("RemoveAll runtimeBase error: %v", err)
	}
	if err := os.Symlink(realBase, runtimeBase); err != nil {
		t.Fatalf("Symlink runtimeBase error: %v", err)
	}
	if _, err := symCleaner.CleanRun("run-01"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("CleanRun on symlinked runtimeBase error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := symCleaner.ListQuarantined(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("ListQuarantined on symlinked runtimeBase error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := symCleaner.ReconcileQuarantine(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("ReconcileQuarantine on symlinked runtimeBase error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := os.Stat(filepath.Join(realBase, "run-01")); err != nil {
		t.Fatalf("realBase/run-01 should remain untouched: %v", err)
	}

	// Identity change between NewCleaner and CleanRun.
	swapBase := filepath.Join(root, "swap-base")
	if err := os.MkdirAll(swapBase, 0o700); err != nil {
		t.Fatalf("MkdirAll swapBase error: %v", err)
	}
	swapCleaner, err := NewCleaner(swapBase)
	if err != nil {
		t.Fatalf("NewCleaner(swapBase) error: %v", err)
	}
	if err := os.Rename(swapBase, filepath.Join(root, "swap-base-old")); err != nil {
		t.Fatalf("Rename swapBase error: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(swapBase, "run-02"), 0o700); err != nil {
		t.Fatalf("recreate swapBase error: %v", err)
	}
	if _, err := swapCleaner.CleanRun("run-02"); !errors.Is(err, ErrBaseDirIdentityChanged) {
		t.Fatalf("expected ErrBaseDirIdentityChanged after swap, got %v", err)
	}

	// Identity change mid-validation inside openBaseDirFD.
	midBase := filepath.Join(root, "mid-base")
	if err := os.MkdirAll(filepath.Join(midBase, "run-03"), 0o700); err != nil {
		t.Fatalf("MkdirAll midBase error: %v", err)
	}
	midCleaner, err := NewCleaner(midBase)
	if err != nil {
		t.Fatalf("NewCleaner(midBase) error: %v", err)
	}
	midCleaner.hooks = &cleanupHooks{
		beforeBaseVerify: func() {
			moved := filepath.Join(root, "mid-base-old")
			_ = os.Rename(midBase, moved)
			_ = os.MkdirAll(midBase, 0o700)
		},
	}
	if _, err := midCleaner.CleanRun("run-03"); !errors.Is(err, ErrBaseDirIdentityChanged) {
		t.Fatalf("expected ErrBaseDirIdentityChanged on mid-validation swap, got %v", err)
	}
}

func TestHardeningSymlinkedAncestorDirectory(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	realParent := filepath.Join(root, "real-parent")
	realBase := filepath.Join(realParent, "jail-base")
	if err := os.MkdirAll(filepath.Join(realBase, "run-01"), 0o700); err != nil {
		t.Fatalf("MkdirAll realBase error: %v", err)
	}

	symParent := filepath.Join(root, "sym-parent")
	if err := os.Symlink(realParent, symParent); err != nil {
		t.Fatalf("Symlink symParent error: %v", err)
	}

	if _, err := NewCleaner(filepath.Join(symParent, "jail-base")); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("NewCleaner with symlinked ancestor error = %v, want %v", err, ErrSymlinkEscape)
	}

	// Runtime ancestor swap after pinning succeeds.
	liveParent := filepath.Join(root, "live-parent")
	liveBase := filepath.Join(liveParent, "jail-base")
	if err := os.MkdirAll(liveBase, 0o700); err != nil {
		t.Fatalf("MkdirAll liveBase error: %v", err)
	}
	cleaner, err := NewCleaner(liveBase)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}
	if err := os.RemoveAll(liveParent); err != nil {
		t.Fatalf("RemoveAll liveParent error: %v", err)
	}
	if err := os.Symlink(realParent, liveParent); err != nil {
		t.Fatalf("Symlink liveParent error: %v", err)
	}

	if _, err := cleaner.CleanRun("run-01"); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("CleanRun with symlinked ancestor error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := cleaner.ListQuarantined(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("ListQuarantined with symlinked ancestor error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := cleaner.ReconcileQuarantine(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("ReconcileQuarantine with symlinked ancestor error = %v, want %v", err, ErrSymlinkEscape)
	}
	if _, err := os.Stat(filepath.Join(realBase, "run-01")); err != nil {
		t.Fatalf("realBase/run-01 should remain untouched: %v", err)
	}
}

func TestHardeningExistingValidQuarantineDataIntactAfterRecovery(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	fixedNow := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// 1. Valid committed quarantine entry.
	if err := os.WriteFile(filepath.Join(baseDir, "run-valid-a"), []byte("valid-a-bytes"), 0o600); err != nil {
		t.Fatalf("WriteFile run-valid-a error: %v", err)
	}
	resA, err := cleaner.CleanRun("run-valid-a")
	if err != nil || resA.Quarantine == nil {
		t.Fatalf("CleanRun run-valid-a error: %v", err)
	}

	// 2. Orphan directory inside .quarantine.
	orphanID := "run-orphan-b-20261203T120000Z-001"
	orphanDir := filepath.Join(baseDir, QuarantineDirName, orphanID)
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("MkdirAll orphanDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "b.txt"), []byte("orphan-b-bytes"), 0o600); err != nil {
		t.Fatalf("WriteFile b.txt error: %v", err)
	}

	// 3. Pending-after-move crash entry.
	if err := os.WriteFile(filepath.Join(baseDir, "run-moved-c"), []byte("moved-c-bytes"), 0o600); err != nil {
		t.Fatalf("WriteFile run-moved-c error: %v", err)
	}
	cleaner.hooks = &cleanupHooks{afterQuarantineMove: func(string) bool { return true }}
	_, _ = cleaner.CleanRun("run-moved-c")
	cleaner.hooks = nil

	// 4. Pending-before-move crash entry.
	unmovedPath := filepath.Join(baseDir, "run-unmoved-d")
	if err := os.WriteFile(unmovedPath, []byte("unmoved-d-bytes"), 0o600); err != nil {
		t.Fatalf("WriteFile run-unmoved-d error: %v", err)
	}
	cleaner.hooks = &cleanupHooks{afterPendingMetadata: func(string) bool { return true }}
	_, _ = cleaner.CleanRun("run-unmoved-d")
	cleaner.hooks = nil

	// 5. Corrupt sidecar.
	corruptPath := filepath.Join(baseDir, QuarantineDirName, "corrupt-e.json")
	if err := os.WriteFile(corruptPath, []byte("not-json"), 0o600); err != nil {
		t.Fatalf("WriteFile corrupt-e.json error: %v", err)
	}

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Valid) != 1 || len(report.Orphaned) != 1 || len(report.Reconciled) != 1 || len(report.Incomplete) != 1 || len(report.Corrupt) != 1 {
		t.Fatalf("unexpected ReconcileReport counts: valid=%d orphaned=%d reconciled=%d incomplete=%d corrupt=%d",
			len(report.Valid), len(report.Orphaned), len(report.Reconciled), len(report.Incomplete), len(report.Corrupt))
	}

	// Verify all preserved payloads remain completely intact.
	gotA, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(resA.Quarantine.QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(gotA, []byte("valid-a-bytes")) {
		t.Fatalf("valid entry A data altered: %q, err=%v", gotA, err)
	}
	gotB, err := os.ReadFile(filepath.Join(orphanDir, "b.txt"))
	if err != nil || !bytes.Equal(gotB, []byte("orphan-b-bytes")) {
		t.Fatalf("orphan entry B data altered: %q, err=%v", gotB, err)
	}
	gotC, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(report.Reconciled[0].QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(gotC, []byte("moved-c-bytes")) {
		t.Fatalf("reconciled entry C data altered: %q, err=%v", gotC, err)
	}
	gotD, err := os.ReadFile(unmovedPath)
	if err != nil || !bytes.Equal(gotD, []byte("unmoved-d-bytes")) {
		t.Fatalf("unmoved entry D data altered: %q, err=%v", gotD, err)
	}
	gotE, err := os.ReadFile(corruptPath)
	if err != nil || !bytes.Equal(gotE, []byte("not-json")) {
		t.Fatalf("corrupt sidecar E altered: %q, err=%v", gotE, err)
	}

	// Explicit operator decision works on reconciled orphan too without deleting data.
	reviewedB, err := cleaner.RecordRecoveryDecision(orphanID, DecisionHold, "retained for review")
	if err != nil || reviewedB.RecoveryDecision != DecisionHold {
		t.Fatalf("RecordRecoveryDecision on orphan failed: rec=%+v err=%v", reviewedB, err)
	}
	gotBAgain, err := os.ReadFile(filepath.Join(orphanDir, "b.txt"))
	if err != nil || !bytes.Equal(gotBAgain, []byte("orphan-b-bytes")) {
		t.Fatalf("orphan entry B deleted after recovery decision: %v", err)
	}

	assertOutsideUntouched(t, outsideFile)
}

func TestHelperConcurrentDecisionWorker(t *testing.T) {
	if os.Getenv("BUGLAB_TEST_CONCURRENT_DECISION_WORKER") != "1" {
		return
	}
	baseDir := os.Getenv("BUGLAB_TEST_BASE_DIR")
	qID := os.Getenv("BUGLAB_TEST_QUARANTINE_ID")
	workerName := os.Getenv("BUGLAB_TEST_WORKER_NAME")
	iters, err := strconv.Atoi(os.Getenv("BUGLAB_TEST_ITERS"))
	if err != nil || iters <= 0 {
		iters = 10
	}
	decision := RecoveryDecision(os.Getenv("BUGLAB_TEST_DECISION"))

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("worker NewCleaner error: %v", err)
	}
	for i := 0; i < iters; i++ {
		note := fmt.Sprintf("%s-iter-%02d", workerName, i)
		rec, err := cleaner.RecordRecoveryDecision(qID, decision, note)
		if err != nil {
			t.Fatalf("worker %s RecordRecoveryDecision iter %d error: %v", workerName, i, err)
		}
		if rec.RecoveryDecision != decision || rec.RecoveryNote != note {
			t.Fatalf("worker %s observed torn returned record: %+v", workerName, rec)
		}
	}
}

func TestHardening21ConcurrentProcessesUpdateSameQuarantineMetadata(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	if err := os.WriteFile(filepath.Join(baseDir, "run-conc-meta"), []byte("quarantine-bytes"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	res, err := cleaner.CleanRun("run-conc-meta")
	if err != nil || res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("CleanRun error: res=%+v err=%v", res, err)
	}
	qID := res.Quarantine.QuarantineID

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}

	runWorker := func(name string, dec RecoveryDecision) *exec.Cmd {
		cmd := exec.Command(exe, "-test.run=^TestHelperConcurrentDecisionWorker$")
		cmd.Env = append(os.Environ(),
			"BUGLAB_TEST_CONCURRENT_DECISION_WORKER=1",
			"BUGLAB_TEST_BASE_DIR="+baseDir,
			"BUGLAB_TEST_QUARANTINE_ID="+qID,
			"BUGLAB_TEST_WORKER_NAME="+name,
			"BUGLAB_TEST_DECISION="+string(dec),
			"BUGLAB_TEST_ITERS=15",
		)
		return cmd
	}

	cmdA := runWorker("workerA", DecisionHold)
	cmdB := runWorker("workerB", DecisionFalsePositive)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, cmd := range []*exec.Cmd{cmdA, cmdB} {
		cmd := cmd
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("worker failed: %v\n%s", err, out)
			}
		}()
	}
	wg.Wait()
	close(errs)

	for wErr := range errs {
		t.Fatal(wErr)
	}

	raw, err := os.ReadFile(filepath.Join(baseDir, QuarantineDirName, qID+".json"))
	if err != nil {
		t.Fatalf("ReadFile metadata error: %v", err)
	}
	finalRec, err := decodeQuarantineRecord(raw)
	if err != nil {
		t.Fatalf("final metadata corrupt after concurrent updates: %v\nraw=%s", err, raw)
	}
	if finalRec.State != StateCommitted || finalRec.ReviewedAt == nil {
		t.Fatalf("unexpected final metadata state: %+v", finalRec)
	}
	validA := finalRec.RecoveryDecision == DecisionHold && strings.HasPrefix(finalRec.RecoveryNote, "workerA-iter-")
	validB := finalRec.RecoveryDecision == DecisionFalsePositive && strings.HasPrefix(finalRec.RecoveryNote, "workerB-iter-")
	if !validA && !validB {
		t.Fatalf("final record has mismatched decision/note pair: %+v", finalRec)
	}

	gotPayload, err := os.ReadFile(filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir)))
	if err != nil || !bytes.Equal(gotPayload, []byte("quarantine-bytes")) {
		t.Fatalf("quarantined artifact modified: %q, err=%v", gotPayload, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening21StalledPendingWriterDoesNotOverwriteOperatorDecision(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-stalled")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "evidence.txt"), []byte("stalled-evidence"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(runDir, "pipe.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}

	tPending := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	tReview := tPending.Add(5 * time.Minute)

	cleanerStalled, err := NewCleaner(baseDir, WithClock(func() time.Time { return tPending }))
	if err != nil {
		t.Fatalf("NewCleaner stalled error: %v", err)
	}
	cleanerOps, err := NewCleaner(baseDir, WithClock(func() time.Time { return tReview }))
	if err != nil {
		t.Fatalf("NewCleaner ops error: %v", err)
	}

	movedReady := make(chan string, 1)
	resumeFinalize := make(chan struct{})
	cleanerStalled.hooks = &cleanupHooks{
		beforeMetadataFinalize: func(qID string) {
			movedReady <- qID
			<-resumeFinalize
		},
	}

	var stalledRes CleanupResult
	var stalledErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		stalledRes, stalledErr = cleanerStalled.CleanRun("run-stalled")
	}()

	qID := <-movedReady

	// While stalled writer pauses before finalizing, reconciler promotes and operator records review.
	report, err := cleanerOps.ReconcileQuarantine()
	if err != nil {
		close(resumeFinalize)
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Reconciled) != 1 || report.Reconciled[0].QuarantineID != qID || report.Reconciled[0].State != StateCommitted {
		close(resumeFinalize)
		t.Fatalf("expected 1 reconciled record, got %+v", report)
	}

	reviewed, err := cleanerOps.RecordRecoveryDecision(qID, DecisionFalsePositive, "operator verified safe")
	if err != nil {
		close(resumeFinalize)
		t.Fatalf("RecordRecoveryDecision error: %v", err)
	}
	if reviewed.RecoveryDecision != DecisionFalsePositive || reviewed.ReviewedAt == nil {
		close(resumeFinalize)
		t.Fatalf("unexpected reviewed record: %+v", reviewed)
	}

	close(resumeFinalize)
	<-done

	if stalledErr != nil {
		t.Fatalf("stalled CleanRun error: %v", stalledErr)
	}
	if stalledRes.Outcome != OutcomeQuarantined || stalledRes.Quarantine == nil {
		t.Fatalf("unexpected stalled result: %+v", stalledRes)
	}
	if stalledRes.Quarantine.RecoveryDecision != DecisionFalsePositive || stalledRes.Quarantine.RecoveryNote != "operator verified safe" {
		t.Fatalf("stalled writer clobbered or misreported operator decision: %+v", stalledRes.Quarantine)
	}

	listed, err := cleanerOps.ListQuarantined()
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListQuarantined error=%v listed=%+v", err, listed)
	}
	if listed[0].State != StateCommitted || listed[0].RecoveryDecision != DecisionFalsePositive || listed[0].RecoveryNote != "operator verified safe" || listed[0].ReviewedAt == nil {
		t.Fatalf("operator decision overwritten on disk: %+v", listed[0])
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHelperConcurrentOrphanReconcileWorker(t *testing.T) {
	if os.Getenv("BUGLAB_TEST_ORPHAN_RECONCILE_WORKER") != "1" {
		return
	}
	baseDir := os.Getenv("BUGLAB_TEST_BASE_DIR")
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("worker NewCleaner error: %v", err)
	}
	if _, err := cleaner.ReconcileQuarantine(); err != nil {
		t.Fatalf("worker ReconcileQuarantine error: %v", err)
	}
}

func TestHardening21ConcurrentOrphanReconciliation(t *testing.T) {
	t.Parallel()

	// Part A: Deterministic EEXIST race during orphan sidecar persistence must not fail or overwrite.
	baseDir, _, outsideFile := setupBaseAndOutside(t)
	raceOrphanID := "run-orphan-eexist-20261203T120000Z-001"
	raceOrphanDir := filepath.Join(baseDir, QuarantineDirName, raceOrphanID)
	if err := os.MkdirAll(raceOrphanDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(raceOrphanDir, "trace.txt"), []byte("keep-orphan"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	cleanerA, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	winnerRec := QuarantineRecord{
		QuarantineID:           raceOrphanID,
		RunID:                  "run-orphan-eexist",
		State:                  StateOrphaned,
		Reason:                 "won-race-orphan-sidecar",
		OriginalRelativePath:   "run-orphan-eexist",
		QuarantinedRelativeDir: filepath.ToSlash(filepath.Join(QuarantineDirName, raceOrphanID)),
		QuarantinedAt:          time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		RecoveryDecision:       DecisionHold,
		RecoveryNote:           "existing winner preserved",
	}
	winnerBytes, err := marshalQuarantineRecord(winnerRec)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}

	cleanerA.hooks = &cleanupHooks{
		beforeOrphanSidecarWrite: func(metaName string) {
			if err := os.WriteFile(filepath.Join(baseDir, QuarantineDirName, metaName), winnerBytes, 0o600); err != nil {
				t.Errorf("external sidecar write error: %v", err)
			}
		},
	}

	report, err := cleanerA.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine on EEXIST failed: %v", err)
	}
	cleanerA.hooks = nil

	if len(report.Orphaned) != 0 || len(report.Valid) != 1 || report.Valid[0].RecoveryNote != "existing winner preserved" {
		t.Fatalf("expected existing winner preserved cleanly in Valid, got %+v", report)
	}
	gotSidecar, err := os.ReadFile(filepath.Join(baseDir, QuarantineDirName, raceOrphanID+".json"))
	if err != nil || !bytes.Equal(gotSidecar, winnerBytes) {
		t.Fatalf("existing orphan metadata overwritten: %q, err=%v", gotSidecar, err)
	}

	// Part B: Multiple real OS processes concurrently running ReconcileQuarantine on multiple orphans.
	procBase, _, procOutside := setupBaseAndOutside(t)
	orphanNames := []string{
		"run-multi-01-20261203T120000Z-001",
		"run-multi-02-20261203T120000Z-001",
		"run-multi-03-20261203T120000Z-001",
		"run-multi-04-20261203T120000Z-001",
	}
	for _, oName := range orphanNames {
		oDir := filepath.Join(procBase, QuarantineDirName, oName)
		if err := os.MkdirAll(oDir, 0o700); err != nil {
			t.Fatalf("MkdirAll orphan error: %v", err)
		}
		if err := os.WriteFile(filepath.Join(oDir, "artifact.bin"), []byte(oName), 0o600); err != nil {
			t.Fatalf("WriteFile orphan artifact error: %v", err)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}
	const procs = 3
	var wg sync.WaitGroup
	errs := make(chan error, procs)
	for i := 0; i < procs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=^TestHelperConcurrentOrphanReconcileWorker$")
			cmd.Env = append(os.Environ(),
				"BUGLAB_TEST_ORPHAN_RECONCILE_WORKER=1",
				"BUGLAB_TEST_BASE_DIR="+procBase,
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				errs <- fmt.Errorf("orphan reconcile worker failed: %v\n%s", err, out)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for wErr := range errs {
		t.Fatal(wErr)
	}

	procCleaner, err := NewCleaner(procBase)
	if err != nil {
		t.Fatalf("NewCleaner procBase error: %v", err)
	}
	listed, err := procCleaner.ListQuarantined()
	if err != nil || len(listed) != len(orphanNames) {
		t.Fatalf("expected %d orphan records, got err=%v listed=%+v", len(orphanNames), err, listed)
	}
	for _, rec := range listed {
		if rec.State != StateOrphaned || rec.RecoveryDecision != DecisionHold {
			t.Fatalf("unexpected orphan record after concurrent reconcile: %+v", rec)
		}
		got, err := os.ReadFile(filepath.Join(procBase, filepath.FromSlash(rec.QuarantinedRelativeDir), "artifact.bin"))
		if err != nil || string(got) != rec.QuarantineID {
			t.Fatalf("orphan artifact corrupted: got=%q err=%v", got, err)
		}
	}
	assertOutsideUntouched(t, outsideFile)
	assertOutsideUntouched(t, procOutside)
}

func TestHardening21EEXISTCollisionFollowedByCrash(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-collide-crash")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	runPayload := filepath.Join(runDir, "run.log")
	if err := os.WriteFile(runPayload, []byte("real-run-payload"), 0o600); err != nil {
		t.Fatalf("WriteFile runPayload error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(runDir, "ambiguous.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}

	fixedNow := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	var collidedID string
	cleaner.hooks = &cleanupHooks{
		beforeMoveToQuarantine: func(candidate string) {
			collidedID = candidate
			foreignDir := filepath.Join(baseDir, QuarantineDirName, candidate)
			if mkErr := os.MkdirAll(foreignDir, 0o700); mkErr != nil {
				t.Errorf("MkdirAll foreignDir error: %v", mkErr)
				return
			}
			if wErr := os.WriteFile(filepath.Join(foreignDir, "foreign-evidence.txt"), []byte("belongs-to-another-run"), 0o600); wErr != nil {
				t.Errorf("WriteFile foreign-evidence error: %v", wErr)
			}
		},
		afterMoveCollisionCrash: func(candidate string) bool {
			return candidate == collidedID
		},
	}

	if _, err := cleaner.CleanRun("run-collide-crash"); !errors.Is(err, errSimulatedCrash) {
		t.Fatalf("expected simulated crash after collision, got %v", err)
	}
	cleaner.hooks = nil

	// ReconcileQuarantine must NOT associate the collided pending sidecar with the foreign directory.
	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Reconciled) != 0 {
		t.Fatalf("collided foreign directory must NEVER be promoted to Reconciled: %+v", report.Reconciled)
	}
	if len(report.Incomplete) != 1 || report.Incomplete[0].QuarantineID != collidedID {
		t.Fatalf("expected conflicted pending record in Incomplete, got %+v", report)
	}
	if report.Incomplete[0].State != StatePending || report.Incomplete[0].RecoveryDecision != DecisionHold || report.Incomplete[0].ConflictNote == "" {
		t.Fatalf("expected pending/HOLD record with ConflictNote, got %+v", report.Incomplete[0])
	}

	// Verify neither foreign directory nor unmoved real run directory was modified or deleted.
	foreignData, err := os.ReadFile(filepath.Join(baseDir, QuarantineDirName, collidedID, "foreign-evidence.txt"))
	if err != nil || !bytes.Equal(foreignData, []byte("belongs-to-another-run")) {
		t.Fatalf("foreign quarantine directory altered: %q, err=%v", foreignData, err)
	}
	unmovedData, err := os.ReadFile(runPayload)
	if err != nil || !bytes.Equal(unmovedData, []byte("real-run-payload")) {
		t.Fatalf("real run entry altered or deleted: %q, err=%v", unmovedData, err)
	}

	// Collided incomplete entry must reject disposal/false-positive decisions.
	if _, err := cleaner.RecordRecoveryDecision(collidedID, DecisionApprovedManualDisposal, "try dispose"); !errors.Is(err, ErrInvalidRecoveryDecision) {
		t.Fatalf("expected ErrInvalidRecoveryDecision on collided entry, got %v", err)
	}

	// Retrying CleanRun quarantines run-collide-crash safely under -002 without touching -001.
	retryRes, err := cleaner.CleanRun("run-collide-crash")
	if err != nil || retryRes.Outcome != OutcomeQuarantined || retryRes.Quarantine == nil {
		t.Fatalf("retry CleanRun error: res=%+v err=%v", retryRes, err)
	}
	if retryRes.Quarantine.QuarantineID == collidedID {
		t.Fatalf("retry must allocate a fresh quarantine ID rather than reusing %s", collidedID)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening21LeftoverTempMetadataHandling(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Create 1 valid committed quarantine entry.
	if err := os.WriteFile(filepath.Join(baseDir, "run-committed"), []byte("committed-data"), 0o600); err != nil {
		t.Fatalf("WriteFile run-committed error: %v", err)
	}
	res, err := cleaner.CleanRun("run-committed")
	if err != nil || res.Quarantine == nil {
		t.Fatalf("CleanRun error: %v", err)
	}
	qDir := filepath.Join(baseDir, QuarantineDirName)

	// 1. Corrupt partial .tmp crash leftover.
	partialTmp := ".quarantine-meta-partial01.tmp"
	partialPath := filepath.Join(qDir, partialTmp)
	if err := os.WriteFile(partialPath, []byte(`{"quarantineId":"broken"`), 0o600); err != nil {
		t.Fatalf("WriteFile partialTmp error: %v", err)
	}

	// 2. Valid JSON .tmp whose target <id>.json does NOT exist (unestablished/uncommitted).
	unmatchedTmp := ".quarantine-meta-unmatched02.tmp"
	unmatchedPath := filepath.Join(qDir, unmatchedTmp)
	unmatchedBytes, err := marshalQuarantineRecord(QuarantineRecord{
		QuarantineID:           "run-unmatched-20261203T120000Z-001",
		RunID:                  "run-unmatched",
		State:                  StatePending,
		Reason:                 "crash before pending rename",
		OriginalRelativePath:   "run-unmatched",
		QuarantinedRelativeDir: ".quarantine/run-unmatched-20261203T120000Z-001",
		QuarantinedAt:          time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		RecoveryDecision:       DecisionHold,
	})
	if err != nil {
		t.Fatalf("marshal unmatched error: %v", err)
	}
	if err := os.WriteFile(unmatchedPath, unmatchedBytes, 0o600); err != nil {
		t.Fatalf("WriteFile unmatchedPath error: %v", err)
	}

	// 3. Symlink masquerading as a .tmp metadata leftover.
	symTmp := ".quarantine-meta-symlink03.tmp"
	symTmpPath := filepath.Join(qDir, symTmp)
	if err := os.Symlink(outsideFile, symTmpPath); err != nil {
		t.Fatalf("Symlink symTmp error: %v", err)
	}

	// 4. Superseded valid .tmp belonging to the already-committed entry above.
	supersededTmp := ".quarantine-meta-superseded04.tmp"
	supersededPath := filepath.Join(qDir, supersededTmp)
	supersededBytes, err := marshalQuarantineRecord(*res.Quarantine)
	if err != nil {
		t.Fatalf("marshal superseded error: %v", err)
	}
	if err := os.WriteFile(supersededPath, supersededBytes, 0o600); err != nil {
		t.Fatalf("WriteFile supersededPath error: %v", err)
	}

	// ListQuarantined must surface all 4 temp leftovers without deleting anything.
	listed, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined error: %v", err)
	}
	var listedTemps int
	for _, rec := range listed {
		if rec.State == StateTempLeftover {
			listedTemps++
			if rec.RecoveryDecision != DecisionHold {
				t.Fatalf("temp leftover missing HOLD decision: %+v", rec)
			}
		}
	}
	if listedTemps != 4 {
		t.Fatalf("expected 4 surfaced temp leftovers in ListQuarantined, got %d (%+v)", listedTemps, listed)
	}

	// ReconcileQuarantine removes ONLY the verified superseded .tmp and surfaces the other 3 preserved.
	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.CleanedTempLeftovers) != 1 || report.CleanedTempLeftovers[0] != supersededTmp {
		t.Fatalf("expected only %s cleaned, got %+v", supersededTmp, report.CleanedTempLeftovers)
	}
	if len(report.TempLeftovers) != 3 {
		t.Fatalf("expected 3 preserved unresolved TempLeftovers, got %+v", report.TempLeftovers)
	}
	for _, preserved := range []string{partialPath, unmatchedPath, symTmpPath} {
		if _, err := os.Lstat(preserved); err != nil {
			t.Fatalf("unresolved temp artifact %q must remain on disk: %v", preserved, err)
		}
	}
	if _, err := os.Lstat(supersededPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("superseded temp file should have been removed: %v", err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening21RejectsInvalidRecoveryDecisions(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	fixedNow := time.Date(2026, 12, 3, 16, 0, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return fixedNow }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// 1. Moved-but-unreconciled StatePending entry.
	movedRun := filepath.Join(baseDir, "run-pending-moved")
	if err := os.MkdirAll(movedRun, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(movedRun, "p.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}
	var movedPendingID string
	cleaner.hooks = &cleanupHooks{
		afterQuarantineMove: func(qID string) bool {
			movedPendingID = qID
			return true
		},
	}
	_, _ = cleaner.CleanRun("run-pending-moved")
	cleaner.hooks = nil

	// 2. Unmoved Incomplete entry.
	unmovedRun := filepath.Join(baseDir, "run-incomplete")
	if err := os.MkdirAll(unmovedRun, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(unmovedRun, "p.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}
	var incompleteID string
	cleaner.hooks = &cleanupHooks{
		afterPendingMetadata: func(qID string) bool {
			incompleteID = qID
			return true
		},
	}
	_, _ = cleaner.CleanRun("run-incomplete")
	cleaner.hooks = nil

	// 3. Corrupt sidecars (broken JSON and unknown JSON field).
	qDir := filepath.Join(baseDir, QuarantineDirName)
	corruptID := "corrupt-sidecar"
	corruptBytes := []byte(`{"quarantineId":"corrupt-sidecar"`)
	if err := os.WriteFile(filepath.Join(qDir, corruptID+".json"), corruptBytes, 0o600); err != nil {
		t.Fatalf("WriteFile corrupt error: %v", err)
	}
	unknownFieldID := "unknown-field-sidecar"
	if err := os.WriteFile(filepath.Join(qDir, unknownFieldID+".json"), []byte(`{"quarantineId":"unknown-field-sidecar","runId":"r1","state":"QUARANTINED","reason":"x","originalRelativePath":"r1","quarantinedRelativeDir":".quarantine/x","quarantinedAt":"2026-12-03T16:00:00Z","bogusField":true}`), 0o600); err != nil {
		t.Fatalf("WriteFile unknownField error: %v", err)
	}

	// Pending (before reconcile), Incomplete (before reconcile), and Corrupt must reject disposal/release.
	for _, id := range []string{movedPendingID, incompleteID, corruptID, unknownFieldID} {
		for _, dec := range []RecoveryDecision{DecisionApprovedManualDisposal, DecisionFalsePositive} {
			if _, err := cleaner.RecordRecoveryDecision(id, dec, "should reject"); !errors.Is(err, ErrInvalidRecoveryDecision) {
				t.Fatalf("RecordRecoveryDecision(%q, %s) error = %v, want %v", id, dec, err, ErrInvalidRecoveryDecision)
			}
		}
	}
	// Corrupt entries must also reject DecisionHold so corrupt evidence is never overwritten.
	if _, err := cleaner.RecordRecoveryDecision(corruptID, DecisionHold, "no overwrite"); !errors.Is(err, ErrInvalidRecoveryDecision) {
		t.Fatalf("RecordRecoveryDecision on corrupt entry with HOLD error = %v, want %v", err, ErrInvalidRecoveryDecision)
	}
	gotCorrupt, err := os.ReadFile(filepath.Join(qDir, corruptID+".json"))
	if err != nil || !bytes.Equal(gotCorrupt, corruptBytes) {
		t.Fatalf("corrupt metadata modified: %q, err=%v", gotCorrupt, err)
	}

	// Reconcile: movedPendingID -> Reconciled (QUARANTINED), incompleteID -> Incomplete (QUARANTINE_PENDING).
	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Reconciled) != 1 || report.Reconciled[0].QuarantineID != movedPendingID {
		t.Fatalf("expected %s reconciled, got %+v", movedPendingID, report.Reconciled)
	}

	// Incomplete still rejects disposal/false-positive even after ReconcileQuarantine.
	for _, dec := range []RecoveryDecision{DecisionApprovedManualDisposal, DecisionFalsePositive} {
		if _, err := cleaner.RecordRecoveryDecision(incompleteID, dec, "still unmoved"); !errors.Is(err, ErrInvalidRecoveryDecision) {
			t.Fatalf("expected rejection on incomplete %q for %s, got %v", incompleteID, dec, err)
		}
	}

	// Reconciled QUARANTINED entry now accepts DecisionFalsePositive cleanly without deleting artifact.
	reviewed, err := cleaner.RecordRecoveryDecision(movedPendingID, DecisionFalsePositive, "reconciled then reviewed")
	if err != nil || reviewed.RecoveryDecision != DecisionFalsePositive {
		t.Fatalf("expected valid review on reconciled entry, rec=%+v err=%v", reviewed, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHelperCheckNoLeakedFDChild(t *testing.T) {
	if os.Getenv("BUGLAB_TEST_FD_LEAK_CHILD") != "1" {
		return
	}
	forbiddenPrefix := filepath.Clean(os.Getenv("BUGLAB_TEST_FORBIDDEN_PREFIX"))
	fdEntries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir /proc/self/fd error: %v", err)
	}
	for _, e := range fdEntries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil {
			continue
		}
		if target == forbiddenPrefix || strings.HasPrefix(target, forbiddenPrefix+string(filepath.Separator)) {
			t.Fatalf("leaked directory/lock FD %s -> %s into child process", e.Name(), target)
		}
	}
}

func TestHardening21NoDirFDLeakAcrossChildExec(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-fd-check")
	subDir := filepath.Join(runDir, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "item.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	// Also seed a quarantined entry so ListQuarantined exercises qFD + lockFD + F_DUPFD_CLOEXEC.
	if err := os.WriteFile(filepath.Join(baseDir, "run-q-fd"), []byte("q"), 0o600); err != nil {
		t.Fatalf("WriteFile run-q-fd error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}
	if _, err := cleaner.CleanRun("run-q-fd"); err != nil {
		t.Fatalf("CleanRun run-q-fd error: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable error: %v", err)
	}

	var hookCalls int
	var sawParentOpenFD bool
	checkChildNoLeak := func() {
		hookCalls++
		fdEntries, rErr := os.ReadDir("/proc/self/fd")
		if rErr != nil {
			t.Errorf("ReadDir /proc/self/fd error: %v", rErr)
			return
		}
		for _, e := range fdEntries {
			target, lErr := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
			if lErr == nil && (target == baseDir || strings.HasPrefix(target, baseDir+string(filepath.Separator))) {
				sawParentOpenFD = true
				break
			}
		}

		cmd := exec.Command(exe, "-test.run=^TestHelperCheckNoLeakedFDChild$")
		cmd.Env = append(os.Environ(),
			"BUGLAB_TEST_FD_LEAK_CHILD=1",
			"BUGLAB_TEST_FORBIDDEN_PREFIX="+baseDir,
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Errorf("child detected leaked FD during %d-th hook call: %v\n%s", hookCalls, cErr, out)
		}
	}

	cleaner.hooks = &cleanupHooks{whileReadingDir: checkChildNoLeak}
	res, err := cleaner.CleanRun("run-fd-check")
	if err != nil || res.Outcome != OutcomeCleaned {
		t.Fatalf("CleanRun error=%v res=%+v", err, res)
	}
	if _, err := cleaner.ListQuarantined(); err != nil {
		t.Fatalf("ListQuarantined error: %v", err)
	}
	cleaner.hooks = nil

	if hookCalls == 0 || !sawParentOpenFD {
		t.Fatalf("expected hook with live parent FDs inside baseDir (hookCalls=%d sawParentOpenFD=%v)", hookCalls, sawParentOpenFD)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening21DirEntryLimitEnforcement(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	if _, err := NewCleaner(baseDir, WithMaxDirEntries(0)); !errors.Is(err, ErrInvalidMaxEntries) {
		t.Fatalf("WithMaxDirEntries(0) error = %v, want %v", err, ErrInvalidMaxEntries)
	}
	if _, err := NewCleaner(baseDir, WithMaxDirEntries(-5)); !errors.Is(err, ErrInvalidMaxEntries) {
		t.Fatalf("WithMaxDirEntries(-5) error = %v, want %v", err, ErrInvalidMaxEntries)
	}

	cleaner, err := NewCleaner(baseDir, WithMaxDirEntries(5))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Within limit (4 entries <= 5): cleans cleanly.
	withinDir := filepath.Join(baseDir, "run-within")
	if err := os.MkdirAll(withinDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(withinDir, fmt.Sprintf("f-%d.txt", i)), []byte("ok"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
	}
	if res, err := cleaner.CleanRun("run-within"); err != nil || res.Outcome != OutcomeCleaned {
		t.Fatalf("expected run-within cleaned, got res=%+v err=%v", res, err)
	}

	// Over limit in single dir (6 entries > 5): explicit ErrTooManyEntries, zero deletions.
	overSingle := filepath.Join(baseDir, "run-over-single")
	if err := os.MkdirAll(overSingle, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(overSingle, fmt.Sprintf("f-%d.txt", i)), []byte("keep"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
	}
	if _, err := cleaner.CleanRun("run-over-single"); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("expected ErrTooManyEntries for 6 entries, got %v", err)
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(overSingle, fmt.Sprintf("f-%d.txt", i))); err != nil {
			t.Fatalf("entry %d should not be partially deleted: %v", i, err)
		}
	}

	// Over limit cumulative across nested subdirectories (1 subdir + 3 root files + 3 sub files = 7 > 5).
	overNested := filepath.Join(baseDir, "run-over-nested")
	overSub := filepath.Join(overNested, "sub")
	if err := os.MkdirAll(overSub, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := os.WriteFile(filepath.Join(overNested, fmt.Sprintf("r-%d.txt", i)), []byte("keep"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
		if err := os.WriteFile(filepath.Join(overSub, fmt.Sprintf("s-%d.txt", i)), []byte("keep"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
	}
	if _, err := cleaner.CleanRun("run-over-nested"); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("expected ErrTooManyEntries across nested subdirs, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(overSub, "s-0.txt")); err != nil {
		t.Fatalf("nested file should not be deleted when operation limit exceeded: %v", err)
	}

	// Quarantine discovery and reconciliation must also return ErrTooManyEntries rather than silently truncating.
	qCleaner, err := NewCleaner(baseDir, WithMaxDirEntries(100))
	if err != nil {
		t.Fatalf("NewCleaner qCleaner error: %v", err)
	}
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("run-q-limit-%d", i)
		if err := os.WriteFile(filepath.Join(baseDir, name), []byte("q"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
		if _, err := qCleaner.CleanRun(name); err != nil {
			t.Fatalf("CleanRun %s error: %v", name, err)
		}
	}
	// .quarantine now has 3 artifacts + 3 .json + .quarantine.lock = 7 entries > 5.
	if _, err := cleaner.ListQuarantined(); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("ListQuarantined expected ErrTooManyEntries, got %v", err)
	}
	if _, err := cleaner.ReconcileQuarantine(); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("ReconcileQuarantine expected ErrTooManyEntries, got %v", err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening21InitialBasePinningFailureExplicit(t *testing.T) {
	t.Parallel()

	root := t.TempDir()

	// 1. Missing base directory must fail explicitly at NewCleaner time (no silent fallback).
	missingBase := filepath.Join(root, "does-not-exist")
	if _, err := NewCleaner(missingBase); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewCleaner(missingBase) error = %v, want %v", err, ErrInvalidBaseDir)
	}

	// Even if directory appears later, failed pinning did not construct a Cleaner.
	if err := os.MkdirAll(missingBase, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	validCleaner, err := NewCleaner(missingBase)
	if err != nil {
		t.Fatalf("NewCleaner(existing missingBase) error: %v", err)
	}
	if validCleaner.pinnedID == nil {
		t.Fatal("expected NewCleaner to pin valid base directory immediately")
	}

	// 2. Non-directory regular file must fail explicitly.
	fileBase := filepath.Join(root, "file-not-dir")
	if err := os.WriteFile(fileBase, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if _, err := NewCleaner(fileBase); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewCleaner(fileBase) error = %v, want %v", err, ErrInvalidBaseDir)
	}

	// 3. Unpinned Cleaner struct must never lazily establish a base identity.
	unpinned := &Cleaner{
		baseDir:           missingBase,
		now:               func() time.Time { return time.Now().UTC() },
		maxDirEntries:     DefaultMaxDirEntries,
		maxRetainedDirFDs: DefaultMaxRetainedDirFDs,
	}
	if _, err := unpinned.CleanRun("run-any"); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("unpinned CleanRun error = %v, want %v", err, ErrInvalidBaseDir)
	}
	if unpinned.pinnedID != nil {
		t.Fatal("openBaseDirFD must never lazily populate pinnedID")
	}
	if _, err := unpinned.ListQuarantined(); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("unpinned ListQuarantined error = %v, want %v", err, ErrInvalidBaseDir)
	}
	if _, err := unpinned.ReconcileQuarantine(); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("unpinned ReconcileQuarantine error = %v, want %v", err, ErrInvalidBaseDir)
	}
}

func TestHardening21NestedDirectoryIdentityRetained(t *testing.T) {
	t.Parallel()

	// Part A: Multi-level nested directories clean completely without reopening subdirs,
	// exercising F_DUPFD_CLOEXEC + Seek(0) across both phases.
	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}
	multiRun := filepath.Join(baseDir, "run-nested-ok")
	deepDir := filepath.Join(multiRun, "sub1", "sub2")
	if err := os.MkdirAll(deepDir, 0o700); err != nil {
		t.Fatalf("MkdirAll deepDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deepDir, "deep.txt"), []byte("deep"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(multiRun, "root.txt"), []byte("root"), 0o600); err != nil {
		t.Fatalf("WriteFile root error: %v", err)
	}
	if res, err := cleaner.CleanRun("run-nested-ok"); err != nil || res.Outcome != OutcomeCleaned {
		t.Fatalf("expected nested run cleaned, got res=%+v err=%v", res, err)
	}
	if _, err := os.Lstat(multiRun); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("multiRun still exists: %v", err)
	}

	// Part B: Swapping a nested subdirectory between inspection and deletion is caught via the
	// retained inspectedDir identity rather than reopening the swapped directory by name.
	swapRun := filepath.Join(baseDir, "run-nested-swap")
	subDir := filepath.Join(swapRun, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatalf("MkdirAll subDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "safe.txt"), []byte("original-safe"), 0o600); err != nil {
		t.Fatalf("WriteFile safe error: %v", err)
	}

	cleaner.hooks = &cleanupHooks{
		afterInspect: func() {
			movedOld := filepath.Join(swapRun, "sub-orig")
			if rErr := os.Rename(subDir, movedOld); rErr != nil {
				t.Errorf("Rename subDir error: %v", rErr)
				return
			}
			if mErr := os.MkdirAll(subDir, 0o700); mErr != nil {
				t.Errorf("MkdirAll swapped subDir error: %v", mErr)
				return
			}
			if wErr := os.WriteFile(filepath.Join(subDir, "swapped-trap.txt"), []byte("do-not-delete"), 0o600); wErr != nil {
				t.Errorf("WriteFile trap error: %v", wErr)
			}
		},
	}

	res, err := cleaner.CleanRun("run-nested-swap")
	cleaner.hooks = nil
	if err != nil {
		t.Fatalf("CleanRun with swapped subdir error: %v", err)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected QUARANTINED when nested dir swapped after inspect, got %+v", res)
	}

	qSubTrap := filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir), "sub", "swapped-trap.txt")
	gotTrap, err := os.ReadFile(qSubTrap)
	if err != nil || !bytes.Equal(gotTrap, []byte("do-not-delete")) {
		t.Fatalf("swapped subdir contents were touched or lost: %q, err=%v", gotTrap, err)
	}
	qOrigSafe := filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir), "sub-orig", "safe.txt")
	gotSafe, err := os.ReadFile(qOrigSafe)
	if err != nil || !bytes.Equal(gotSafe, []byte("original-safe")) {
		t.Fatalf("original subdir contents lost: %q, err=%v", gotSafe, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening211TempOperatorReviewPreserved(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	tCommit := time.Date(2026, 12, 3, 17, 0, 0, 0, time.UTC)
	cleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return tCommit }))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	if err := os.WriteFile(filepath.Join(baseDir, "run-temp-review"), []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	res, err := cleaner.CleanRun("run-temp-review")
	if err != nil || res.Quarantine == nil {
		t.Fatalf("CleanRun error: res=%+v err=%v", res, err)
	}
	qID := res.Quarantine.QuarantineID
	qDir := filepath.Join(baseDir, QuarantineDirName)

	// 1. Uncommitted operator FALSE_POSITIVE review in .tmp with newer review timestamp.
	reviewTime := tCommit.Add(2 * time.Minute)
	uncommittedReview := *res.Quarantine
	uncommittedReview.RecoveryDecision = DecisionFalsePositive
	uncommittedReview.RecoveryNote = "operator approved false positive before rename"
	uncommittedReview.ReviewedAt = &reviewTime
	writeTmp := func(name string, rec QuarantineRecord) string {
		data, mErr := marshalQuarantineRecord(rec)
		if mErr != nil {
			t.Fatalf("marshal error: %v", mErr)
		}
		p := filepath.Join(qDir, name)
		if wErr := os.WriteFile(p, data, 0o600); wErr != nil {
			t.Fatalf("WriteFile %s error: %v", name, wErr)
		}
		return p
	}
	uncommittedReviewPath := writeTmp(".quarantine-meta-review01.tmp", uncommittedReview)

	// 2. Same-timestamp competing decision at ReviewedAt == T1 (after committed entry itself gets T1 Hold review).
	tFirstReview := tCommit.Add(1 * time.Minute)
	reviewCleaner, err := NewCleaner(baseDir, WithClock(func() time.Time { return tFirstReview }))
	if err != nil {
		t.Fatalf("NewCleaner reviewCleaner error: %v", err)
	}
	if _, err := reviewCleaner.RecordRecoveryDecision(qID, DecisionHold, "initial hold note"); err != nil {
		t.Fatalf("RecordRecoveryDecision HOLD error: %v", err)
	}
	sameTimeCompeting := *res.Quarantine
	sameTimeCompeting.RecoveryDecision = DecisionApprovedManualDisposal
	sameTimeCompeting.RecoveryNote = "competing disposal decision"
	sameTimeCompeting.ReviewedAt = &tFirstReview
	sameTimeCompetingPath := writeTmp(".quarantine-meta-same02.tmp", sameTimeCompeting)

	// 3. Missing ClaimNonce .tmp claiming same RunID/QuarantineID (must not auto-delete).
	noNonceTmp := *res.Quarantine
	noNonceTmp.State = StatePending
	noNonceTmp.ClaimNonce = ""
	noNoncePath := writeTmp(".quarantine-meta-nononce03.tmp", noNonceTmp)

	// 4. Genuine superseded pending .tmp matching exact ClaimNonce & RunID without operator review.
	supersededPending := *res.Quarantine
	supersededPending.State = StatePending
	supersededPending.RecoveryDecision = DecisionHold
	supersededPending.RecoveryNote = ""
	supersededPending.ReviewedAt = nil
	supersededPath := writeTmp(".quarantine-meta-pending04.tmp", supersededPending)

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.CleanedTempLeftovers) != 1 || report.CleanedTempLeftovers[0] != ".quarantine-meta-pending04.tmp" {
		t.Fatalf("expected only superseded pending temp cleaned, got %+v", report.CleanedTempLeftovers)
	}
	if len(report.TempLeftovers) != 3 {
		t.Fatalf("expected 3 preserved TempLeftovers, got %d (%+v)", len(report.TempLeftovers), report.TempLeftovers)
	}
	for _, keep := range []string{uncommittedReviewPath, sameTimeCompetingPath, noNoncePath} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("temp file %q must remain preserved on disk: %v", keep, err)
		}
	}
	if _, err := os.Lstat(supersededPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("superseded pending temp %q should be cleaned: %v", supersededPath, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening211FIFONonBlockingAndLockRelease(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	if err := os.WriteFile(filepath.Join(baseDir, "run-fifo-target"), []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	res, err := cleaner.CleanRun("run-fifo-target")
	if err != nil || res.Quarantine == nil {
		t.Fatalf("CleanRun error: %v", err)
	}
	qID := res.Quarantine.QuarantineID
	qDir := filepath.Join(baseDir, QuarantineDirName)

	// Direct check: readRegularFileAt must fail immediately on a FIFO without blocking.
	directFIFO := filepath.Join(t.TempDir(), "direct.fifo")
	if err := syscall.Mkfifo(directFIFO, 0o600); err != nil {
		t.Fatalf("Mkfifo directFIFO error: %v", err)
	}
	dirFD, err := syscall.Open(filepath.Dir(directFIFO), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Open dir error: %v", err)
	}
	defer syscall.Close(dirFD)

	doneDirect := make(chan error, 1)
	go func() {
		_, rErr := readRegularFileAt(dirFD, "direct.fifo")
		doneDirect <- rErr
	}()
	select {
	case rErr := <-doneDirect:
		if !errors.Is(rErr, ErrNotRegularFile) {
			t.Fatalf("readRegularFileAt FIFO error = %v, want %v", rErr, ErrNotRegularFile)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("readRegularFileAt blocked on FIFO")
	}

	// Race test under lock: swap <qID>.json with a FIFO right between fstatat and readRegularFileAt.
	metaPath := filepath.Join(qDir, qID+".json")
	origMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("ReadFile origMeta error: %v", err)
	}
	var swappedOnce sync.Once
	cleaner.hooks = &cleanupHooks{
		beforeMetadataRead: func(name string) {
			if name == qID+".json" {
				swappedOnce.Do(func() {
					_ = os.Remove(metaPath)
					_ = syscall.Mkfifo(metaPath, 0o600)
				})
			}
		},
	}

	doneDecision := make(chan error, 1)
	go func() {
		_, dErr := cleaner.RecordRecoveryDecision(qID, DecisionFalsePositive, "after fifo swap")
		doneDecision <- dErr
	}()
	select {
	case dErr := <-doneDecision:
		if !errors.Is(dErr, ErrInvalidRecoveryDecision) {
			t.Fatalf("RecordRecoveryDecision after FIFO swap error = %v, want %v", dErr, ErrInvalidRecoveryDecision)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RecordRecoveryDecision blocked on FIFO while holding quarantine lock")
	}
	cleaner.hooks = nil

	// Confirm the quarantine lock was released cleanly by invoking another Cleaner immediately.
	secondCleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner second error: %v", err)
	}
	doneList := make(chan ([]QuarantineRecord), 1)
	go func() {
		recs, lErr := secondCleaner.ListQuarantined()
		if lErr != nil {
			t.Errorf("ListQuarantined error: %v", lErr)
		}
		doneList <- recs
	}()
	select {
	case recs := <-doneList:
		if len(recs) == 0 || recs[0].State != StateCorrupt {
			t.Fatalf("expected corrupt non-regular record reported for FIFO metadata, got %+v", recs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second Cleaner hung waiting for quarantine lock after FIFO error")
	}

	// Restore valid JSON metadata and confirm ListQuarantined cleans cleanly too.
	_ = os.Remove(metaPath)
	if err := os.WriteFile(metaPath, origMeta, 0o600); err != nil {
		t.Fatalf("restore origMeta error: %v", err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening211ClaimNonceStrictEnforcement(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		mutateRec func(rec *QuarantineRecord)
	}{
		{
			name: "missing_empty_nonce",
			mutateRec: func(rec *QuarantineRecord) {
				rec.ClaimNonce = ""
			},
		},
		{
			name: "mismatched_nonce",
			mutateRec: func(rec *QuarantineRecord) {
				rec.ClaimNonce = "ffffffffffffffffffffffffffffffff"
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			baseDir, _, outsideFile := setupBaseAndOutside(t)
			runName := "run-" + strings.ReplaceAll(tc.name, "_", "-")
			if err := os.WriteFile(filepath.Join(baseDir, runName), []byte("nonce-payload"), 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}

			cleaner, err := NewCleaner(baseDir)
			if err != nil {
				t.Fatalf("NewCleaner error: %v", err)
			}

			var tamperedBytes []byte
			var metaFile string
			cleaner.hooks = &cleanupHooks{
				beforeMetadataFinalize: func(qID string) {
					metaFile = filepath.Join(baseDir, QuarantineDirName, qID+".json")
					raw, rErr := os.ReadFile(metaFile)
					if rErr != nil {
						t.Errorf("ReadFile metaFile error: %v", rErr)
						return
					}
					rec, dErr := decodeQuarantineRecord(raw)
					if dErr != nil {
						t.Errorf("decode error: %v", dErr)
						return
					}
					tc.mutateRec(&rec)
					b, mErr := marshalQuarantineRecord(rec)
					if mErr != nil {
						t.Errorf("marshal error: %v", mErr)
						return
					}
					tamperedBytes = b
					if wErr := os.WriteFile(metaFile, b, 0o600); wErr != nil {
						t.Errorf("WriteFile tampered error: %v", wErr)
					}
				},
			}

			if _, err := cleaner.CleanRun(runName); !errors.Is(err, ErrQuarantineConflict) {
				t.Fatalf("expected ErrQuarantineConflict for %s, got %v", tc.name, err)
			}
			gotAfter, err := os.ReadFile(metaFile)
			if err != nil || !bytes.Equal(gotAfter, tamperedBytes) {
				t.Fatalf("tampered sidecar should not be overwritten on conflict: %q, err=%v", gotAfter, err)
			}
			assertOutsideUntouched(t, outsideFile)
		})
	}
}

func TestHardening211OperatorHoldDuringMoveFinalizationGap(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-hold-during-gap")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(runDir, "p.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}

	tMove := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)
	tHold := tMove.Add(30 * time.Second)
	cleanerStalled, err := NewCleaner(baseDir, WithClock(func() time.Time { return tMove }))
	if err != nil {
		t.Fatalf("NewCleaner stalled error: %v", err)
	}
	cleanerOps, err := NewCleaner(baseDir, WithClock(func() time.Time { return tHold }))
	if err != nil {
		t.Fatalf("NewCleaner ops error: %v", err)
	}

	moved := make(chan string, 1)
	resume := make(chan struct{})
	cleanerStalled.hooks = &cleanupHooks{
		beforeMetadataFinalize: func(qID string) {
			moved <- qID
			<-resume
		},
	}

	var res CleanupResult
	var cleanErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, cleanErr = cleanerStalled.CleanRun("run-hold-during-gap")
	}()

	qID := <-moved

	// Operator records HOLD + triage note BEFORE Lock 2 finalizes.
	held, err := cleanerOps.RecordRecoveryDecision(qID, DecisionHold, "operator triaging early")
	if err != nil {
		close(resume)
		t.Fatalf("RecordRecoveryDecision HOLD error: %v", err)
	}
	if held.ReviewedAt == nil || held.RecoveryNote != "operator triaging early" {
		close(resume)
		t.Fatalf("unexpected held record: %+v", held)
	}

	close(resume)
	<-done

	if cleanErr != nil {
		t.Fatalf("stalled CleanRun error: %v", cleanErr)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected OutcomeQuarantined, got %+v", res)
	}
	// Must transition cleanly to QUARANTINED (never stuck in QUARANTINE_PENDING) and keep operator note/review timestamp.
	if res.Quarantine.State != StateCommitted {
		t.Fatalf("moved entry stuck in %s, want %s", res.Quarantine.State, StateCommitted)
	}
	if res.Quarantine.RecoveryDecision != DecisionHold || res.Quarantine.RecoveryNote != "operator triaging early" || res.Quarantine.ReviewedAt == nil {
		t.Fatalf("operator triage note/timestamp lost during finalization: %+v", res.Quarantine)
	}

	listed, err := cleanerOps.ListQuarantined()
	if err != nil || len(listed) != 1 || listed[0].State != StateCommitted || listed[0].RecoveryNote != "operator triaging early" {
		t.Fatalf("unexpected on-disk state after finalization: err=%v listed=%+v", err, listed)
	}

	// Now final decision succeeds smoothly.
	finalDec, err := cleanerOps.RecordRecoveryDecision(qID, DecisionFalsePositive, "confirmed benign")
	if err != nil || finalDec.RecoveryDecision != DecisionFalsePositive {
		t.Fatalf("expected DecisionFalsePositive after finalization, rec=%+v err=%v", finalDec, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening211CollisionPreservesNoteAndExposesForeignDir(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	runDir := filepath.Join(baseDir, "run-collide-note")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "mine.txt"), []byte("my-run"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(runDir, "p.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	var collidedID string
	cleaner.hooks = &cleanupHooks{
		beforeMoveToQuarantine: func(candidate string) {
			collidedID = candidate
			foreignDir := filepath.Join(baseDir, QuarantineDirName, candidate)
			_ = os.MkdirAll(foreignDir, 0o700)
			_ = os.WriteFile(filepath.Join(foreignDir, "foreign.txt"), []byte("foreign-data"), 0o600)
		},
		afterMoveCollisionCrash: func(candidate string) bool {
			return candidate == collidedID
		},
	}
	if _, err := cleaner.CleanRun("run-collide-note"); !errors.Is(err, errSimulatedCrash) {
		t.Fatalf("expected simulated crash, got %v", err)
	}
	cleaner.hooks = nil

	// Operator records an explicit HOLD note prior to ReconcileQuarantine.
	held, err := cleaner.RecordRecoveryDecision(collidedID, DecisionHold, "operator saw collision")
	if err != nil || held.RecoveryNote != "operator saw collision" {
		t.Fatalf("RecordRecoveryDecision HOLD failed: rec=%+v err=%v", held, err)
	}

	report, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("ReconcileQuarantine error: %v", err)
	}
	if len(report.Reconciled) != 0 || len(report.Incomplete) != 1 || len(report.Orphaned) != 1 {
		t.Fatalf("expected 1 Incomplete + 1 foreign Orphaned + 0 Reconciled, got %+v", report)
	}
	inc := report.Incomplete[0]
	if inc.RecoveryNote != "operator saw collision" {
		t.Fatalf("operator RecoveryNote overwritten by ReconcileQuarantine: got %q", inc.RecoveryNote)
	}
	if inc.QuarantinedRelativeDir != "" {
		t.Fatalf("collided Incomplete must not point QuarantinedRelativeDir to foreign dir, got %q", inc.QuarantinedRelativeDir)
	}
	if inc.ConflictNote == "" {
		t.Fatal("expected non-empty ConflictNote on Incomplete record")
	}

	foreign := report.Orphaned[0]
	if foreign.QuarantineID != collidedID || foreign.State != StateOrphaned || foreign.RunID != "" {
		t.Fatalf("unexpected foreign orphan record: %+v", foreign)
	}
	if foreign.QuarantinedRelativeDir != filepath.ToSlash(filepath.Join(QuarantineDirName, collidedID)) {
		t.Fatalf("foreign orphan missing directory path: %+v", foreign)
	}

	// Second reconcile must remain idempotent and keep preserving operator note.
	report2, err := cleaner.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("second ReconcileQuarantine error: %v", err)
	}
	if len(report2.Incomplete) != 1 || report2.Incomplete[0].RecoveryNote != "operator saw collision" || report2.Incomplete[0].QuarantinedRelativeDir != "" {
		t.Fatalf("second ReconcileQuarantine mutated incomplete record: %+v", report2.Incomplete)
	}
	if len(report2.Orphaned) != 1 {
		t.Fatalf("second ReconcileQuarantine must continue surfacing foreign dir in Orphaned: %+v", report2.Orphaned)
	}

	// ListQuarantined also exposes both the pending conflict record and foreign orphan record.
	listed, err := cleaner.ListQuarantined()
	if err != nil || len(listed) != 2 {
		t.Fatalf("expected 2 records in ListQuarantined (conflict pending + foreign orphan), err=%v listed=%+v", err, listed)
	}
	assertOutsideUntouched(t, outsideFile)
}

func countOpenFDsWithPrefix(t *testing.T, prefix string) int {
	t.Helper()

	entries, rErr := os.ReadDir("/proc/self/fd")
	if rErr != nil {
		t.Fatalf("ReadDir /proc/self/fd error: %v", rErr)
	}
	var count int
	for _, e := range entries {
		target, lErr := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if lErr == nil && (target == prefix || strings.HasPrefix(target, prefix+string(filepath.Separator))) {
			count++
		}
	}
	return count
}

func TestHardening211DirectoryFDRetention512And513(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	if _, err := NewCleaner(baseDir, WithMaxRetainedDirFDs(0)); !errors.Is(err, ErrInvalidMaxRetainedDirFDs) {
		t.Fatalf("WithMaxRetainedDirFDs(0) error = %v, want %v", err, ErrInvalidMaxRetainedDirFDs)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	countOpenFDsInDir := func(prefix string) int {
		return countOpenFDsWithPrefix(t, prefix)
	}

	makeNestedSubdirs := func(runPath string, n int) {
		// Create 16 top-level subdirs and distribute remaining children inside them (depth <= 2)
		// so total retained subdirectories beneath runDir equals n without hitting maxCleanDepth.
		const topGroups = 16
		var created int
		for g := 0; g < topGroups && created < n; g++ {
			gDir := filepath.Join(runPath, fmt.Sprintf("g-%02d", g))
			if mErr := os.MkdirAll(gDir, 0o700); mErr != nil {
				t.Fatalf("MkdirAll group error: %v", mErr)
			}
			created++
		}
		for i := 0; created < n; i++ {
			g := i % topGroups
			leaf := filepath.Join(runPath, fmt.Sprintf("g-%02d", g), fmt.Sprintf("sub-%03d", i))
			if mErr := os.MkdirAll(leaf, 0o700); mErr != nil {
				t.Fatalf("MkdirAll leaf error: %v", mErr)
			}
			if wErr := os.WriteFile(filepath.Join(leaf, "data.txt"), []byte("evidence"), 0o600); wErr != nil {
				t.Fatalf("WriteFile leaf error: %v", wErr)
			}
			created++
		}
	}

	// Case 1: Exactly 512 nested subdirectories -> cleaned cleanly, 0 leaked FDs.
	run512 := filepath.Join(baseDir, "run-512")
	makeNestedSubdirs(run512, 512)
	res512, err := cleaner.CleanRun("run-512")
	if err != nil || res512.Outcome != OutcomeCleaned {
		t.Fatalf("expected 512 subdirectories cleaned cleanly, got res=%+v err=%v", res512, err)
	}
	if _, err := os.Lstat(run512); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("run-512 still exists: %v", err)
	}
	if openCount := countOpenFDsInDir(baseDir); openCount != 0 {
		t.Fatalf("expected 0 open FDs inside baseDir after 512 cleanup, got %d", openCount)
	}

	// Case 2: 513 nested subdirectories -> closes retained FDs cleanly and preserves all evidence in quarantine.
	run513 := filepath.Join(baseDir, "run-513")
	makeNestedSubdirs(run513, 513)
	res513, err := cleaner.CleanRun("run-513")
	if err != nil {
		t.Fatalf("CleanRun run-513 error: %v", err)
	}
	if res513.Outcome != OutcomeQuarantined || res513.Quarantine == nil {
		t.Fatalf("expected 513 subdirectories quarantined at FD limit, got %+v", res513)
	}
	if openCount := countOpenFDsInDir(baseDir); openCount != 0 {
		t.Fatalf("expected 0 open FDs inside baseDir after 513 quarantine fallback, got %d", openCount)
	}
	sampleLeaf := filepath.Join(baseDir, filepath.FromSlash(res513.Quarantine.QuarantinedRelativeDir), "g-00", "sub-000", "data.txt")
	gotEvidence, err := os.ReadFile(sampleLeaf)
	if err != nil || !bytes.Equal(gotEvidence, []byte("evidence")) {
		t.Fatalf("quarantine fallback did not preserve evidence: %q, err=%v", gotEvidence, err)
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening211SharedOperationBudgetAndPartialDeletionRecovery(t *testing.T) {
	t.Parallel()

	baseDir, _, outsideFile := setupBaseAndOutside(t)
	cleaner, err := NewCleaner(baseDir, WithMaxDirEntries(5))
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}

	// Run starts with 4 safe files (inspect reads 4 out of shared budget 5 -> remaining=1).
	runPartial := filepath.Join(baseDir, "run-partial-exhaust")
	if err := os.MkdirAll(runPartial, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(runPartial, fmt.Sprintf("f-%d.txt", i)), []byte("initial"), 0o600); err != nil {
			t.Fatalf("WriteFile error: %v", err)
		}
	}

	// Between inspection and deletion, inject 3 additional files -> total scanned exceeds shared budget 5
	// AFTER Phase 2 has already deleted the initial 4 files.
	cleaner.hooks = &cleanupHooks{
		afterInspect: func() {
			for i := 0; i < 3; i++ {
				_ = os.WriteFile(filepath.Join(runPartial, fmt.Sprintf("late-%d.txt", i)), []byte("surviving-late"), 0o600)
			}
		},
	}

	res, cleanErr := cleaner.CleanRun("run-partial-exhaust")
	cleaner.hooks = nil

	if !errors.Is(cleanErr, ErrTooManyEntries) {
		t.Fatalf("expected ErrTooManyEntries after Phase-2 budget exhaustion, got res=%+v err=%v", res, cleanErr)
	}
	if res.Outcome != OutcomeQuarantined || res.Quarantine == nil {
		t.Fatalf("expected surviving partial run quarantined rather than left in baseDir, got %+v", res)
	}
	if _, err := os.Lstat(runPartial); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partially deleted run dir should have been moved out of baseDir: %v", err)
	}

	qRunDir := filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir))
	for i := 0; i < 3; i++ {
		got, err := os.ReadFile(filepath.Join(qRunDir, fmt.Sprintf("late-%d.txt", i)))
		if err != nil || !bytes.Equal(got, []byte("surviving-late")) {
			t.Fatalf("expected surviving file late-%d.txt in quarantine, got=%q err=%v", i, got, err)
		}
	}
	assertOutsideUntouched(t, outsideFile)
}

func TestHardening211LockIntegrityAndScanDetection(t *testing.T) {
	t.Parallel()

	// Case 1: Lockfile replaced with symlink or churned inode during lock acquisition.
	baseDir, _, outsideFile := setupBaseAndOutside(t)
	if err := os.WriteFile(filepath.Join(baseDir, "run-lock-sym"), []byte("q"), 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}
	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}
	if _, err := cleaner.CleanRun("run-lock-sym"); err != nil {
		t.Fatalf("CleanRun error: %v", err)
	}

	lockPath := filepath.Join(baseDir, QuarantineDirName, quarantineLockName)

	// Subcase 1a: Symlink swap between Flock and post-lock fstatat check.
	cleaner.hooks = &cleanupHooks{
		beforeLockVerify: func() {
			_ = os.Remove(lockPath)
			_ = os.Symlink(outsideFile, lockPath)
		},
	}
	if _, err := cleaner.ListQuarantined(); !errors.Is(err, ErrSymlinkEscape) {
		t.Fatalf("expected ErrSymlinkEscape when lockfile swapped to symlink, got %v", err)
	}
	cleaner.hooks = nil
	_ = os.Remove(lockPath)

	// Subcase 1b: Repeated unlink+recreate churn causes explicit ErrQuarantineConflict.
	cleaner.hooks = &cleanupHooks{
		beforeLockVerify: func() {
			_ = os.Remove(lockPath)
			_ = os.WriteFile(lockPath, []byte("churn"), 0o600)
		},
	}
	if _, err := cleaner.ReconcileQuarantine(); !errors.Is(err, ErrQuarantineConflict) {
		t.Fatalf("expected ErrQuarantineConflict under continuous lockfile churn, got %v", err)
	}
	cleaner.hooks = nil

	// Case 2: Lockfile unlinked AFTER lock acquisition but BEFORE directory scan must return an error,
	// never a misleading successful listing.
	cleaner.hooks = &cleanupHooks{
		afterLockAcquire: func() {
			_ = os.Remove(lockPath)
		},
	}
	listed, err := cleaner.ListQuarantined()
	if !errors.Is(err, ErrQuarantineConflict) || listed != nil {
		t.Fatalf("expected ErrQuarantineConflict and nil listing when lockfile is missing, got err=%v, listed=%+v", err, listed)
	}

	report, err := cleaner.ReconcileQuarantine()
	if !errors.Is(err, ErrQuarantineConflict) {
		t.Fatalf("expected ErrQuarantineConflict from ReconcileQuarantine when lockfile is missing, got err=%v, report=%+v", err, report)
	}
	cleaner.hooks = nil
	assertOutsideUntouched(t, outsideFile)
}

type lockAbortFixture struct {
	baseDir           string
	outsideFile       string
	qDir              string
	lockPath          string
	committedMetaPath string
	committedRunFile  string
	orphanDir         string
	orphanMetaPath    string
	supersededTmpName string
	supersededTmpPath string
}

func setupLockAbortFixture(t *testing.T) lockAbortFixture {
	t.Helper()

	baseDir, _, outsideFile := setupBaseAndOutside(t)

	committedDir := filepath.Join(baseDir, "run-committed")
	if err := os.MkdirAll(committedDir, 0o700); err != nil {
		t.Fatalf("MkdirAll committedDir error: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(committedDir, "escape")); err != nil {
		t.Fatalf("Symlink escape error: %v", err)
	}
	committedPayload := filepath.Join(committedDir, "keep.txt")
	if err := os.WriteFile(committedPayload, []byte("keep-committed"), 0o600); err != nil {
		t.Fatalf("WriteFile committedPayload error: %v", err)
	}

	cleaner, err := NewCleaner(baseDir)
	if err != nil {
		t.Fatalf("NewCleaner error: %v", err)
	}
	res, err := cleaner.CleanRun("run-committed")
	if err != nil {
		t.Fatalf("CleanRun(run-committed) error: %v", err)
	}
	if res.Quarantine == nil || res.Quarantine.ClaimNonce == "" {
		t.Fatalf("expected committed quarantine record with ClaimNonce, got %+v", res.Quarantine)
	}

	qDir := filepath.Join(baseDir, QuarantineDirName)
	lockPath := filepath.Join(qDir, quarantineLockName)
	committedMetaPath := filepath.Join(qDir, res.Quarantine.QuarantineID+".json")
	committedRunFile := filepath.Join(baseDir, filepath.FromSlash(res.Quarantine.QuarantinedRelativeDir), "keep.txt")

	superseded := *res.Quarantine
	superseded.State = StatePending
	rawTmp, err := marshalQuarantineRecord(superseded)
	if err != nil {
		t.Fatalf("marshalQuarantineRecord error: %v", err)
	}
	supersededTmpName := ".quarantine-meta-superseded.tmp"
	supersededTmpPath := filepath.Join(qDir, supersededTmpName)
	if err := os.WriteFile(supersededTmpPath, rawTmp, 0o600); err != nil {
		t.Fatalf("WriteFile supersededTmpPath error: %v", err)
	}

	orphanID := "run-orphan-20261203T120000Z-001"
	orphanDir := filepath.Join(qDir, orphanID)
	if err := os.MkdirAll(orphanDir, 0o700); err != nil {
		t.Fatalf("MkdirAll orphanDir error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orphanDir, "orphan.txt"), []byte("keep-orphan"), 0o600); err != nil {
		t.Fatalf("WriteFile orphan payload error: %v", err)
	}

	return lockAbortFixture{
		baseDir:           baseDir,
		outsideFile:       outsideFile,
		qDir:              qDir,
		lockPath:          lockPath,
		committedMetaPath: committedMetaPath,
		committedRunFile:  committedRunFile,
		orphanDir:         orphanDir,
		orphanMetaPath:    filepath.Join(qDir, orphanID+".json"),
		supersededTmpName: supersededTmpName,
		supersededTmpPath: supersededTmpPath,
	}
}

func assertLockAbortPreservedState(t *testing.T, fx lockAbortFixture) {
	t.Helper()

	if _, err := os.Lstat(fx.orphanMetaPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no orphan sidecar written after lock compromise (%s), err=%v", fx.orphanMetaPath, err)
	}
	if _, err := os.Lstat(fx.supersededTmpPath); err != nil {
		t.Fatalf("expected superseded .tmp preserved after lock compromise (%s): %v", fx.supersededTmpPath, err)
	}
	if _, err := os.Lstat(fx.committedMetaPath); err != nil {
		t.Fatalf("expected committed metadata preserved (%s): %v", fx.committedMetaPath, err)
	}
	gotCommitted, err := os.ReadFile(fx.committedRunFile)
	if err != nil || !bytes.Equal(gotCommitted, []byte("keep-committed")) {
		t.Fatalf("expected committed payload preserved (%s): got=%q err=%v", fx.committedRunFile, gotCommitted, err)
	}
	gotOrphan, err := os.ReadFile(filepath.Join(fx.orphanDir, "orphan.txt"))
	if err != nil || !bytes.Equal(gotOrphan, []byte("keep-orphan")) {
		t.Fatalf("expected orphan payload preserved: got=%q err=%v", gotOrphan, err)
	}
	assertOutsideUntouched(t, fx.outsideFile)
}

func assertCooperatingCleanerRecovers(t *testing.T, fx lockAbortFixture) {
	t.Helper()

	cleaner2, err := NewCleaner(fx.baseDir)
	if err != nil {
		t.Fatalf("NewCleaner recovery error: %v", err)
	}
	report, err := cleaner2.ReconcileQuarantine()
	if err != nil {
		t.Fatalf("subsequent ReconcileQuarantine recovery error: %v", err)
	}
	if len(report.Orphaned) != 1 || report.Orphaned[0].QuarantineID != filepath.Base(fx.orphanDir) {
		t.Fatalf("expected subsequent cleaner to reconcile 1 orphan, got %+v", report.Orphaned)
	}
	if len(report.CleanedTempLeftovers) != 1 || report.CleanedTempLeftovers[0] != fx.supersededTmpName {
		t.Fatalf("expected subsequent cleaner to clean %q, got %+v", fx.supersededTmpName, report.CleanedTempLeftovers)
	}
	if _, err := os.Lstat(fx.orphanMetaPath); err != nil {
		t.Fatalf("expected orphan sidecar created on recovery: %v", err)
	}
	if _, err := os.Lstat(fx.supersededTmpPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected superseded .tmp cleaned on recovery, err=%v", err)
	}
	assertOutsideUntouched(t, fx.outsideFile)
}

func TestHardening212ReconcileAbortsOnCompromisedLockIntegrity(t *testing.T) {
	t.Parallel()

	t.Run("unlink_after_lock_acquire", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		cleaner, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner error: %v", err)
		}
		cleaner.hooks = &cleanupHooks{
			afterLockAcquire: func() {
				_ = os.Remove(fx.lockPath)
			},
		}

		_, err = cleaner.ReconcileQuarantine()
		if !errors.Is(err, ErrQuarantineConflict) {
			t.Fatalf("expected ErrQuarantineConflict when lockfile removed after acquire, got %v", err)
		}
		assertLockAbortPreservedState(t, fx)
		assertCooperatingCleanerRecovers(t, fx)
	})

	t.Run("symlink_replacement_during_scan", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		cleaner, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner error: %v", err)
		}
		cleaner.hooks = &cleanupHooks{
			whileReadingDir: func() {
				_ = os.Remove(fx.lockPath)
				_ = os.Symlink(fx.outsideFile, fx.lockPath)
			},
		}

		_, err = cleaner.ReconcileQuarantine()
		if !errors.Is(err, ErrSymlinkEscape) {
			t.Fatalf("expected ErrSymlinkEscape when lockfile replaced with symlink, got %v", err)
		}
		assertLockAbortPreservedState(t, fx)

		if err := os.Remove(fx.lockPath); err != nil {
			t.Fatalf("Remove lock symlink error: %v", err)
		}
		assertCooperatingCleanerRecovers(t, fx)
	})

	t.Run("fifo_replacement_during_scan", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		cleaner, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner error: %v", err)
		}
		cleaner.hooks = &cleanupHooks{
			whileReadingDir: func() {
				_ = os.Remove(fx.lockPath)
				_ = syscall.Mkfifo(fx.lockPath, 0o600)
			},
		}

		_, err = cleaner.ReconcileQuarantine()
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("expected ErrNotRegularFile when lockfile replaced with FIFO, got %v", err)
		}
		assertLockAbortPreservedState(t, fx)

		if err := os.Remove(fx.lockPath); err != nil {
			t.Fatalf("Remove lock FIFO error: %v", err)
		}
		assertCooperatingCleanerRecovers(t, fx)
	})

	t.Run("inode_replaced_before_pass2_orphan_write", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		cleaner, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner error: %v", err)
		}
		cleaner.hooks = &cleanupHooks{
			beforeOrphanSidecarWrite: func(_ string) {
				_ = os.Remove(fx.lockPath)
				_ = os.WriteFile(fx.lockPath, []byte("rogue-lock"), 0o600)
			},
		}

		_, err = cleaner.ReconcileQuarantine()
		if !errors.Is(err, ErrQuarantineConflict) {
			t.Fatalf("expected ErrQuarantineConflict when lockfile inode replaced before Pass 2 write, got %v", err)
		}
		assertLockAbortPreservedState(t, fx)
		assertCooperatingCleanerRecovers(t, fx)
	})

	t.Run("fifo_before_pass3_temp_unlink", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		if err := os.RemoveAll(fx.orphanDir); err != nil {
			t.Fatalf("RemoveAll orphanDir error: %v", err)
		}
		cleaner, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner error: %v", err)
		}
		cleaner.hooks = &cleanupHooks{
			beforeMetadataRead: func(metaName string) {
				if metaName == fx.supersededTmpName {
					_ = os.Remove(fx.lockPath)
					_ = syscall.Mkfifo(fx.lockPath, 0o600)
				}
			},
		}

		_, err = cleaner.ReconcileQuarantine()
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("expected ErrNotRegularFile when lockfile replaced with FIFO before Pass 3 unlink, got %v", err)
		}
		if _, err := os.Lstat(fx.supersededTmpPath); err != nil {
			t.Fatalf("expected superseded .tmp preserved after Pass 3 abort: %v", err)
		}
		if _, err := os.Lstat(fx.committedMetaPath); err != nil {
			t.Fatalf("expected committed metadata preserved after Pass 3 abort: %v", err)
		}

		if err := os.Remove(fx.lockPath); err != nil {
			t.Fatalf("Remove lock FIFO error: %v", err)
		}
		cleaner2, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner recovery error: %v", err)
		}
		report, err := cleaner2.ReconcileQuarantine()
		if err != nil {
			t.Fatalf("subsequent ReconcileQuarantine recovery error: %v", err)
		}
		if len(report.CleanedTempLeftovers) != 1 || report.CleanedTempLeftovers[0] != fx.supersededTmpName {
			t.Fatalf("expected subsequent cleaner to clean %q, got %+v", fx.supersededTmpName, report.CleanedTempLeftovers)
		}
		assertOutsideUntouched(t, fx.outsideFile)
	})

	t.Run("fifo_before_pass1_pending_promotion", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)

		pendingDir := filepath.Join(fx.baseDir, "run-pending")
		if err := os.MkdirAll(pendingDir, 0o700); err != nil {
			t.Fatalf("MkdirAll pendingDir error: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pendingDir, "pending.txt"), []byte("keep-pending"), 0o600); err != nil {
			t.Fatalf("WriteFile pending.txt error: %v", err)
		}
		if err := syscall.Mkfifo(filepath.Join(pendingDir, "trigger.pipe"), 0o600); err != nil {
			t.Fatalf("Mkfifo trigger.pipe error: %v", err)
		}

		cleaner, err := NewCleaner(fx.baseDir)
		if err != nil {
			t.Fatalf("NewCleaner error: %v", err)
		}
		var pendingID string
		cleaner.hooks = &cleanupHooks{
			afterQuarantineMove: func(qID string) bool {
				pendingID = qID
				return true
			},
		}
		if _, err := cleaner.CleanRun("run-pending"); !errors.Is(err, errSimulatedCrash) {
			t.Fatalf("expected errSimulatedCrash during setup, got %v", err)
		}
		if pendingID == "" {
			t.Fatalf("expected non-empty pendingID after quarantine move")
		}

		cleaner.hooks = &cleanupHooks{
			beforeMetadataRead: func(metaName string) {
				if metaName == pendingID+".json" {
					_ = os.Remove(fx.lockPath)
					_ = syscall.Mkfifo(fx.lockPath, 0o600)
				}
			},
		}
		_, err = cleaner.ReconcileQuarantine()
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("expected ErrNotRegularFile when lockfile replaced with FIFO before Pass 1 promotion, got %v", err)
		}

		pendingMetaPath := filepath.Join(fx.qDir, pendingID+".json")
		rawPending, err := os.ReadFile(pendingMetaPath)
		if err != nil {
			t.Fatalf("ReadFile pendingMetaPath error: %v", err)
		}
		decodedPending, err := decodeQuarantineRecord(rawPending)
		if err != nil {
			t.Fatalf("decodeQuarantineRecord error: %v", err)
		}
		if decodedPending.State != StatePending {
			t.Fatalf("expected pending metadata to remain unpromoted %q after lock abort, got %q", StatePending, decodedPending.State)
		}
		assertLockAbortPreservedState(t, fx)

		if err := os.Remove(fx.lockPath); err != nil {
			t.Fatalf("Remove lock FIFO error: %v", err)
		}
		assertCooperatingCleanerRecovers(t, fx)

		rawPromoted, err := os.ReadFile(pendingMetaPath)
		if err != nil {
			t.Fatalf("ReadFile promoted pendingMetaPath error: %v", err)
		}
		decodedPromoted, err := decodeQuarantineRecord(rawPromoted)
		if err != nil {
			t.Fatalf("decodeQuarantineRecord promoted error: %v", err)
		}
		if decodedPromoted.State != StateCommitted {
			t.Fatalf("expected pending metadata promoted to %q on clean recovery, got %q", StateCommitted, decodedPromoted.State)
		}
	})
}

func assertLockAbortFixtureListed(t *testing.T, fx lockAbortFixture) {
	t.Helper()

	cleaner, err := NewCleaner(fx.baseDir)
	if err != nil {
		t.Fatalf("NewCleaner listing recovery error: %v", err)
	}
	listed, err := cleaner.ListQuarantined()
	if err != nil {
		t.Fatalf("ListQuarantined recovery error: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("expected 3 records (1 committed, 1 orphan, 1 temp leftover), got %d: %+v", len(listed), listed)
	}

	var committedCount, orphanCount, tempCount int
	for _, rec := range listed {
		if rec.QuarantineID == quarantineLockName {
			t.Fatalf("unexpected lockfile record in valid listing: %+v", rec)
		}
		switch rec.State {
		case StateCommitted:
			committedCount++
		case StateOrphaned:
			if rec.QuarantineID == filepath.Base(fx.orphanDir) {
				orphanCount++
			}
		case StateTempLeftover:
			if rec.TempArtifact == fx.supersededTmpName {
				tempCount++
			}
		}
	}
	if committedCount != 1 || orphanCount != 1 || tempCount != 1 {
		t.Fatalf("unexpected listed breakdown (committed=%d orphan=%d temp=%d): %+v",
			committedCount, orphanCount, tempCount, listed)
	}
	if openFDs := countOpenFDsWithPrefix(t, fx.baseDir); openFDs != 0 {
		t.Fatalf("expected 0 open FDs inside baseDir after listing, got %d", openFDs)
	}
	assertOutsideUntouched(t, fx.outsideFile)
}

func assertFlockUnlocked(t *testing.T, lockPath string) {
	t.Helper()

	fd, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("Open lockfile %q for flock probe error: %v", lockPath, err)
	}
	defer syscall.Close(fd)

	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatalf("expected lockfile %q flock to be released after failure, got %v", lockPath, err)
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
}

func TestHardening212ListQuarantinedLockIntegrity(t *testing.T) {
	t.Parallel()

	t.Run("normal_intact_lock_listing", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		assertLockAbortFixtureListed(t, fx)
		assertLockAbortPreservedState(t, fx)
	})

	compromiseCases := []struct {
		name           string
		setupHooks     func(fx lockAbortFixture) *cleanupHooks
		wantErr        error
		removeLockPath bool
	}{
		{
			name: "regular_file_inode_replacement_after_lock_acquire",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				return &cleanupHooks{
					afterLockAcquire: func() {
						_ = os.Remove(fx.lockPath)
						_ = os.WriteFile(fx.lockPath, []byte("rogue-lock-after-acquire"), 0o600)
					},
				}
			},
			wantErr: ErrQuarantineConflict,
		},
		{
			name: "regular_file_inode_replacement_during_sidecar_read",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				targetMeta := filepath.Base(fx.committedMetaPath)
				return &cleanupHooks{
					beforeMetadataRead: func(metaName string) {
						if metaName == targetMeta {
							_ = os.Remove(fx.lockPath)
							_ = os.WriteFile(fx.lockPath, []byte("rogue-lock-sidecar"), 0o600)
						}
					},
				}
			},
			wantErr: ErrQuarantineConflict,
		},
		{
			name: "regular_file_inode_replacement_during_temp_read",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				return &cleanupHooks{
					beforeMetadataRead: func(metaName string) {
						if metaName == fx.supersededTmpName {
							_ = os.Remove(fx.lockPath)
							_ = os.WriteFile(fx.lockPath, []byte("rogue-lock-temp"), 0o600)
						}
					},
				}
			},
			wantErr: ErrQuarantineConflict,
		},
		{
			name: "symlink_replacement_during_scan",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				return &cleanupHooks{
					whileReadingDir: func() {
						_ = os.Remove(fx.lockPath)
						_ = os.Symlink(fx.outsideFile, fx.lockPath)
					},
				}
			},
			wantErr:        ErrSymlinkEscape,
			removeLockPath: true,
		},
		{
			name: "fifo_replacement_during_scan",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				return &cleanupHooks{
					whileReadingDir: func() {
						_ = os.Remove(fx.lockPath)
						_ = syscall.Mkfifo(fx.lockPath, 0o600)
					},
				}
			},
			wantErr:        ErrNotRegularFile,
			removeLockPath: true,
		},
		{
			name: "lockfile_deleted_during_dir_scan",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				return &cleanupHooks{
					whileReadingDir: func() {
						_ = os.Remove(fx.lockPath)
					},
				}
			},
			wantErr: ErrQuarantineConflict,
		},
		{
			name: "lockfile_deleted_during_temp_read",
			setupHooks: func(fx lockAbortFixture) *cleanupHooks {
				return &cleanupHooks{
					beforeMetadataRead: func(metaName string) {
						if metaName == fx.supersededTmpName {
							_ = os.Remove(fx.lockPath)
						}
					},
				}
			},
			wantErr: ErrQuarantineConflict,
		},
	}

	for _, tc := range compromiseCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fx := setupLockAbortFixture(t)
			cleaner, err := NewCleaner(fx.baseDir)
			if err != nil {
				t.Fatalf("NewCleaner error: %v", err)
			}
			cleaner.hooks = tc.setupHooks(fx)

			type listResult struct {
				recs []QuarantineRecord
				err  error
			}
			done := make(chan listResult, 1)
			go func() {
				recs, lErr := cleaner.ListQuarantined()
				done <- listResult{recs: recs, err: lErr}
			}()

			var res listResult
			select {
			case res = <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("ListQuarantined timed out/blocked on %s", tc.name)
			}

			if !errors.Is(res.err, tc.wantErr) || res.recs != nil {
				t.Fatalf("ListQuarantined(%s) got recs=%+v err=%v, want nil recs and %v",
					tc.name, res.recs, res.err, tc.wantErr)
			}
			if openFDs := countOpenFDsWithPrefix(t, fx.baseDir); openFDs != 0 {
				t.Fatalf("expected 0 open FDs inside baseDir after failed %s, got %d", tc.name, openFDs)
			}
			assertLockAbortPreservedState(t, fx)

			if tc.removeLockPath {
				if err := os.Remove(fx.lockPath); err != nil {
					t.Fatalf("Remove compromised lockfile %q error: %v", fx.lockPath, err)
				}
			}
			assertLockAbortFixtureListed(t, fx)
		})
	}

	t.Run("flock_released_and_recovery_on_intact_lock_error", func(t *testing.T) {
		t.Parallel()
		fx := setupLockAbortFixture(t)
		limitedCleaner, err := NewCleaner(fx.baseDir, WithMaxDirEntries(1))
		if err != nil {
			t.Fatalf("NewCleaner limited error: %v", err)
		}
		if listed, err := limitedCleaner.ListQuarantined(); !errors.Is(err, ErrTooManyEntries) || listed != nil {
			t.Fatalf("expected ErrTooManyEntries and nil listing, got listed=%+v err=%v", listed, err)
		}
		if openFDs := countOpenFDsWithPrefix(t, fx.baseDir); openFDs != 0 {
			t.Fatalf("expected 0 open FDs inside baseDir after ErrTooManyEntries, got %d", openFDs)
		}
		assertFlockUnlocked(t, fx.lockPath)
		assertLockAbortFixtureListed(t, fx)
	})
}
