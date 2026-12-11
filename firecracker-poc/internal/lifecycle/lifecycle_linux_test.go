//go:build linux

package lifecycle

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"buglab/firecracker-poc/internal/cleanup"
	"buglab/firecracker-poc/internal/registry"
)

func setupRealStoreAndCleaner(t *testing.T, clk Clock) (string, string, *registry.Store, *cleanup.Cleaner) {
	t.Helper()

	root := t.TempDir()
	regDir := filepath.Join(root, "registry")
	baseDir := filepath.Join(root, "jail-base")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatalf("MkdirAll regDir: %v", err)
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatalf("MkdirAll baseDir: %v", err)
	}

	store, err := registry.NewStore(regDir, registry.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("registry.NewStore error: %v", err)
	}
	cleaner, err := cleanup.NewCleaner(baseDir, cleanup.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("cleanup.NewCleaner error: %v", err)
	}
	return regDir, baseDir, store, cleaner
}

func TestLinuxRealRegistryAndCleanerEndToEndAndQuarantinePreservation(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC))
	_, baseDir, store, cleaner := setupRealStoreAndCleaner(t, clk)
	adapter := NewMockAdapter(WithAutoSuccess())

	mgr, err := NewManager(store, cleaner, adapter, WithClock(clk))
	if err != nil {
		t.Fatalf("NewManager error: %v", err)
	}
	ctx := context.Background()

	// Normal completed run: creates workspace directory, completes, and removes dir on disk.
	const cleanID = "linux-clean-run-01"
	cleanDir := filepath.Join(baseDir, cleanID)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		t.Fatalf("MkdirAll cleanDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "boot.log"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile boot.log: %v", err)
	}

	if _, err := mgr.CreateRun(ctx, cleanID); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: cleanID}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := mgr.CompleteRun(ctx, cleanID); err != nil {
		t.Fatalf("CompleteRun error: %v", err)
	}
	clk.Advance(time.Second)
	cleanSum, err := mgr.InitiateCleanup(ctx, cleanID)
	if err != nil {
		t.Fatalf("InitiateCleanup cleanID error: %v", err)
	}
	if cleanSum.Record.Status != registry.StatusCleaned {
		t.Fatalf("cleanID status = %s, want CLEANED", cleanSum.Record.Status)
	}
	if _, statErr := os.Lstat(cleanDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected run directory %q deleted, Lstat err = %v", cleanDir, statErr)
	}

	// Ambiguous run containing an external symlink must quarantine safely without touching outside file.
	outsideDir := filepath.Join(t.TempDir(), "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("MkdirAll outsideDir: %v", err)
	}
	outsideFile := filepath.Join(outsideDir, "host-secret.txt")
	if err := os.WriteFile(outsideFile, []byte("keep-intact"), 0o600); err != nil {
		t.Fatalf("WriteFile outsideFile: %v", err)
	}

	const qID = "linux-quarantine-run-01"
	qRunDir := filepath.Join(baseDir, qID)
	if err := os.MkdirAll(qRunDir, 0o700); err != nil {
		t.Fatalf("MkdirAll qRunDir: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(qRunDir, "escape-link")); err != nil {
		t.Fatalf("Symlink escape-link: %v", err)
	}

	if _, err := mgr.CreateRun(ctx, qID); err != nil {
		t.Fatalf("CreateRun qID error: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := mgr.StartRun(ctx, ExecutionConfig{RunID: qID}); err != nil {
		t.Fatalf("StartRun qID error: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := mgr.FailRun(ctx, qID, "simulated sandbox error"); err != nil {
		t.Fatalf("FailRun qID error: %v", err)
	}
	clk.Advance(time.Second)
	qSum, err := mgr.InitiateCleanup(ctx, qID)
	if err != nil {
		t.Fatalf("InitiateCleanup qID error: %v", err)
	}
	if qSum.Record.Status != registry.StatusQuarantined {
		t.Fatalf("qID status = %s, want QUARANTINED", qSum.Record.Status)
	}
	if qSum.Record.Recovery == nil || qSum.Record.Recovery.QuarantineDir == "" {
		t.Fatalf("expected persisted quarantine recovery info, got %+v", qSum.Record.Recovery)
	}

	qDiskPath := filepath.Join(baseDir, qSum.Record.Recovery.QuarantineDir)
	if _, err := os.Lstat(qDiskPath); err != nil {
		t.Fatalf("expected quarantined directory %q preserved on disk, err = %v", qDiskPath, err)
	}

	// Second InitiateCleanup must preserve quarantined data and never move to CLEANED.
	qSum2, err := mgr.InitiateCleanup(ctx, qID)
	if err != nil {
		t.Fatalf("repeat InitiateCleanup qID error: %v", err)
	}
	if !qSum2.AlreadyQuarantined || qSum2.Record.Status != registry.StatusQuarantined {
		t.Fatalf("unexpected repeat cleanup on quarantined run: %+v", qSum2)
	}
	if _, err := os.Lstat(qDiskPath); err != nil {
		t.Fatalf("quarantined directory removed by repeat cleanup: %v", err)
	}
	gotOutside, err := os.ReadFile(outsideFile)
	if err != nil || string(gotOutside) != "keep-intact" {
		t.Fatalf("outside file altered: data=%q err=%v", gotOutside, err)
	}
}

func TestLinuxRestartCrashRecoveryPreservesAmbiguousTempAndQuarantined(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC))
	regDir, baseDir, store1, cleaner1 := setupRealStoreAndCleaner(t, clk)
	adapter1 := NewMockAdapter(WithAutoSuccess())

	mgr1, err := NewManager(store1, cleaner1, adapter1, WithClock(clk))
	if err != nil {
		t.Fatalf("NewManager 1 error: %v", err)
	}
	ctx := context.Background()

	// Process 1 creates multiple runs before an unexpected stop:
	// - run-crash-running: RUNNING with removable workspace dir
	// - run-crash-stopping: STOPPING with symlink trap -> quarantines conservatively
	// - run-crash-created: CREATED without workspace dir
	// - run-prior-cleaned: already CLEANED
	for _, id := range []string{"run-crash-running", "run-crash-stopping", "run-crash-created", "run-prior-cleaned"} {
		if _, err := mgr1.CreateRun(ctx, id); err != nil {
			t.Fatalf("CreateRun(%s) error: %v", id, err)
		}
	}

	outsideTarget := filepath.Join(t.TempDir(), "host-target.txt")
	if err := os.WriteFile(outsideTarget, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("WriteFile outsideTarget: %v", err)
	}

	runningDir := filepath.Join(baseDir, "run-crash-running")
	stoppingDir := filepath.Join(baseDir, "run-crash-stopping")
	if err := os.MkdirAll(runningDir, 0o700); err != nil {
		t.Fatalf("MkdirAll runningDir: %v", err)
	}
	if err := os.MkdirAll(stoppingDir, 0o700); err != nil {
		t.Fatalf("MkdirAll stoppingDir: %v", err)
	}
	if err := os.Symlink(outsideTarget, filepath.Join(stoppingDir, "bad-link")); err != nil {
		t.Fatalf("Symlink bad-link: %v", err)
	}

	clk.Advance(time.Second)
	if _, err := mgr1.StartRun(ctx, ExecutionConfig{RunID: "run-crash-running"}); err != nil {
		t.Fatalf("StartRun running error: %v", err)
	}
	if _, err := mgr1.StartRun(ctx, ExecutionConfig{RunID: "run-crash-stopping"}); err != nil {
		t.Fatalf("StartRun stopping error: %v", err)
	}
	// Leave run-crash-stopping in persisted STOPPING state directly (simulating crash mid-teardown).
	reason := "cancelled: interrupted before finish"
	if _, err := store1.Update("run-crash-stopping", registry.UpdateRequest{
		Status: registry.StatusStopping,
		Error:  &reason,
	}); err != nil {
		t.Fatalf("store1.Update STOPPING error: %v", err)
	}
	if _, err := mgr1.InitiateCleanup(ctx, "run-prior-cleaned"); err != nil {
		t.Fatalf("InitiateCleanup prior-cleaned error: %v", err)
	}

	// Simulate an interrupted leftover .registry-*.tmp snapshot with incomplete/corrupt JSON.
	leftoverTmp := filepath.Join(regDir, ".registry-crash-123.tmp")
	if err := os.WriteFile(leftoverTmp, []byte(`{"version":1,"runs":{"incomplete":`), 0o600); err != nil {
		t.Fatalf("WriteFile leftoverTmp: %v", err)
	}

	// Simulate restart: build brand-new Store, Cleaner wrapper with call counter, Adapter, Manager.
	clk.Advance(5 * time.Second)
	store2, err := registry.NewStore(regDir, registry.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("registry.NewStore 2 error: %v", err)
	}
	cleaner2Real, err := cleanup.NewCleaner(baseDir, cleanup.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("cleanup.NewCleaner 2 error: %v", err)
	}
	cleaner2Spy := newSpyCleaner(cleaner2Real)
	adapter2 := NewMockAdapter()

	mgr2, err := NewManager(store2, cleaner2Spy, adapter2, WithClock(clk), WithGracePeriod(time.Second))
	if err != nil {
		t.Fatalf("NewManager 2 error: %v", err)
	}

	summary1, err := mgr2.RecoverAbandoned(ctx)
	if err != nil {
		t.Fatalf("RecoverAbandoned #1 error: %v", err)
	}
	if summary1.AbandonedRuns != 3 || summary1.CleanedRuns != 2 || summary1.QuarantinedRuns != 1 {
		t.Fatalf("unexpected recovery summary #1: %+v", summary1)
	}
	if len(summary1.RegistryReport.PreservedTempFiles) != 1 || summary1.RegistryReport.PreservedTempFiles[0] != ".registry-crash-123.tmp" {
		t.Fatalf("expected leftover incomplete temp snapshot preserved, got %+v", summary1.RegistryReport)
	}
	if _, err := os.Lstat(leftoverTmp); err != nil {
		t.Fatalf("expected %q preserved on disk after recovery, err = %v", leftoverTmp, err)
	}

	// Verify persisted statuses and preserved failure details (none became STOPPED).
	rRunning, err := store2.Get("run-crash-running")
	if err != nil || rRunning.Status != registry.StatusCleaned || !strings.Contains(rRunning.Error, "abandoned unfinished execution") {
		t.Fatalf("run-crash-running record = %+v err=%v", rRunning, err)
	}
	if _, statErr := os.Lstat(runningDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected runningDir removed, statErr = %v", statErr)
	}

	rStopping, err := store2.Get("run-crash-stopping")
	if err != nil || rStopping.Status != registry.StatusQuarantined || rStopping.Recovery == nil || rStopping.Recovery.QuarantineDir == "" {
		t.Fatalf("run-crash-stopping record = %+v err=%v", rStopping, err)
	}
	if _, err := os.Lstat(filepath.Join(baseDir, rStopping.Recovery.QuarantineDir)); err != nil {
		t.Fatalf("quarantine dir missing on disk: %v", err)
	}

	rCreated, err := store2.Get("run-crash-created")
	if err != nil || rCreated.Status != registry.StatusCleaned {
		t.Fatalf("run-crash-created record = %+v err=%v", rCreated, err)
	}

	// Repeated recovery must be idempotent, preserve temp/quarantine, and never re-clean any run.
	clk.Advance(time.Second)
	summary2, err := mgr2.RecoverAbandoned(ctx)
	if err != nil {
		t.Fatalf("RecoverAbandoned #2 error: %v", err)
	}
	if summary2.AbandonedRuns != 0 {
		t.Fatalf("expected 0 abandoned runs on repeat recovery, got %+v", summary2)
	}
	if cleaner2Spy.Calls("run-crash-running") != 1 || cleaner2Spy.Calls("run-crash-stopping") != 1 ||
		cleaner2Spy.Calls("run-crash-created") != 1 || cleaner2Spy.Calls("run-prior-cleaned") != 0 {
		t.Fatalf("unexpected cleanup call counts after repeat recovery: %v", cleaner2Spy.callsByRun)
	}
	if _, err := os.Lstat(leftoverTmp); err != nil {
		t.Fatalf("incomplete temp file deleted on repeat recovery: %v", err)
	}
}

func TestLinuxWatchdogDetectsExpiredPersistedRunAcrossRestartAndRegistryErrors(t *testing.T) {
	t.Parallel()

	clk := newFakeClock(time.Date(2026, 12, 11, 17, 0, 0, 0, time.UTC))
	regDir, baseDir, store1, cleaner1 := setupRealStoreAndCleaner(t, clk)
	adapter1 := NewMockAdapter()

	mgr1, err := NewManager(store1, cleaner1, adapter1, WithClock(clk))
	if err != nil {
		t.Fatalf("NewManager 1 error: %v", err)
	}
	ctx := context.Background()

	const runID = "linux-persisted-wd-01"
	if _, err := mgr1.CreateRun(ctx, runID); err != nil {
		t.Fatalf("CreateRun error: %v", err)
	}
	if _, err := mgr1.StartRun(ctx, ExecutionConfig{RunID: runID}); err != nil {
		t.Fatalf("StartRun error: %v", err)
	}

	// Simulate restart with fresh Watchdog (no in-memory tracked runs) and clock advanced past MaxDuration.
	clk.Advance(31 * time.Second)
	store2, err := registry.NewStore(regDir, registry.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("registry.NewStore 2 error: %v", err)
	}
	cleaner2, err := cleanup.NewCleaner(baseDir, cleanup.WithClock(clk.Now))
	if err != nil {
		t.Fatalf("cleanup.NewCleaner 2 error: %v", err)
	}
	adapter2 := NewMockAdapter()
	mgr2, err := NewManager(store2, cleaner2, adapter2, WithClock(clk), WithGracePeriod(2*time.Second))
	if err != nil {
		t.Fatalf("NewManager 2 error: %v", err)
	}
	wd2, err := NewWatchdog(mgr2, WatchdogConfig{MaxDuration: 30 * time.Second}, WithWatchdogClock(clk))
	if err != nil {
		t.Fatalf("NewWatchdog 2 error: %v", err)
	}
	if wd2.TrackedCount() != 0 {
		t.Fatalf("expected 0 tracked runs before ScanOnce, got %d", wd2.TrackedCount())
	}

	if err := wd2.ScanOnce(ctx); err != nil {
		t.Fatalf("ScanOnce across restart error: %v", err)
	}
	rec, err := store2.Get(runID)
	if err != nil {
		t.Fatalf("store2.Get error: %v", err)
	}
	if rec.Status != registry.StatusFailed {
		t.Fatalf("persisted status after restart Watchdog ScanOnce = %s, want FAILED", rec.Status)
	}

	// Verify real corrupt registry.json prevents silent recovery success.
	regFile := filepath.Join(regDir, registry.DefaultRegistryFilename)
	if err := os.WriteFile(regFile, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("WriteFile corrupt registry.json: %v", err)
	}
	if _, err := mgr2.RecoverAbandoned(ctx); err == nil {
		t.Fatal("expected RecoverAbandoned error on corrupt registry.json")
	}
}
