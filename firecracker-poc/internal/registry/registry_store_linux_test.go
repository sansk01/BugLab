//go:build linux

package registry

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"buglab/firecracker-poc/internal/safety"
)

func TestRegistryCreateAndRetrieve(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "registry")
	baseTime := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	store, err := NewStore(dir, WithClock(fixedClock(baseTime)))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	created, err := store.Create("run-01")
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if created.RunID != "run-01" || created.Status != StatusCreated {
		t.Fatalf("unexpected created record: %+v", created)
	}
	if !created.CreatedAt.Equal(baseTime) || !created.UpdatedAt.Equal(baseTime) {
		t.Fatalf("unexpected timestamps: %+v", created)
	}

	got, err := store.Get("run-01")
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if got != created {
		t.Fatalf("Get = %+v, want %+v", got, created)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat registry dir error: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("registry dir permissions = %o, want 0700", perm)
	}

	info, err := os.Stat(store.Path())
	if err != nil {
		t.Fatalf("Stat registry file error: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("registry file permissions = %o, want 0600", perm)
	}
}

func TestRegistryUpdateExistingRun(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "registry")
	baseTime := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	store, err := NewStore(dir, WithClock(fixedClock(baseTime)))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	created, err := store.Create("run-update")
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}

	steps := []Status{StatusStaged, StatusConfigured, StatusRunning, StatusStopping, StatusStopped}
	prev := created
	for _, next := range steps {
		updated, err := store.Update("run-update", UpdateRequest{Status: next})
		if err != nil {
			t.Fatalf("Update(%s) error: %v", next, err)
		}
		if updated.Status != next {
			t.Fatalf("Status = %s, want %s", updated.Status, next)
		}
		if !updated.CreatedAt.Equal(created.CreatedAt) {
			t.Fatalf("CreatedAt changed: %v vs %v", updated.CreatedAt, created.CreatedAt)
		}
		if !updated.UpdatedAt.After(prev.UpdatedAt) {
			t.Fatalf("UpdatedAt did not advance: %v <= %v", updated.UpdatedAt, prev.UpdatedAt)
		}
		prev = updated
	}

	updated, err := store.Update("run-update", UpdateRequest{
		Status: StatusQuarantined,
		Error:  strPtr("ambiguous subdirectory"),
		Recovery: &RecoveryInfo{
			Reason:        "unreadable dir",
			QuarantineDir: ".quarantine/run-update-001",
			OperatorNote:  "awaiting manual inspection",
		},
	})
	if err != nil {
		t.Fatalf("Update(QUARANTINED) error: %v", err)
	}
	if updated.Error != "ambiguous subdirectory" || updated.Recovery == nil {
		t.Fatalf("expected error and recovery info, got %+v", updated)
	}

	got, err := store.Get("run-update")
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if got.Status != StatusQuarantined || got.Recovery == nil || got.Recovery.Reason != "unreadable dir" {
		t.Fatalf("persisted record mismatch: %+v", got)
	}
}

func TestRegistryRejectsDuplicateRunIDs(t *testing.T) {
	t.Parallel()

	store, err := NewStore(filepath.Join(t.TempDir(), "registry"))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	if _, err := store.Create("run-dup"); err != nil {
		t.Fatalf("first Create error: %v", err)
	}
	if _, err := store.Create("run-dup"); !errors.Is(err, ErrDuplicateRunID) {
		t.Fatalf("duplicate Create error = %v, want %v", err, ErrDuplicateRunID)
	}
}

func TestRegistryRejectsInvalidRunIDs(t *testing.T) {
	t.Parallel()

	store, err := NewStore(filepath.Join(t.TempDir(), "registry"))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	invalidIDs := []string{
		"",
		"..",
		"../escape",
		"BadUpper",
		"with space",
		"slash/id",
		"null\x00byte",
		"semi;colon",
	}

	for _, id := range invalidIDs {
		if _, err := store.Create(id); err == nil {
			t.Fatalf("Create(%q) expected error, got nil", id)
		}
		if _, err := store.Get(id); err == nil {
			t.Fatalf("Get(%q) expected error, got nil", id)
		}
		if _, err := store.Update(id, UpdateRequest{Status: StatusStaged}); err == nil {
			t.Fatalf("Update(%q) expected error, got nil", id)
		}
	}

	if err := safety.ValidateRunID("valid-id-1"); err != nil {
		t.Fatalf("unexpected validation failure on valid ID: %v", err)
	}
}

func TestRegistryRejectsInvalidStatusTransitions(t *testing.T) {
	t.Parallel()

	store, err := NewStore(filepath.Join(t.TempDir(), "registry"))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	if _, err := store.Create("run-state"); err != nil {
		t.Fatalf("Create error: %v", err)
	}

	if _, err := store.Update("run-state", UpdateRequest{Status: Status("BOGUS")}); !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("Update bogus status error = %v, want %v", err, ErrInvalidStatus)
	}

	if _, err := store.Update("run-state", UpdateRequest{Status: StatusRunning}); !errors.Is(err, ErrInvalidStatusTransition) {
		t.Fatalf("CREATED->RUNNING error = %v, want %v", err, ErrInvalidStatusTransition)
	}

	for _, next := range []Status{StatusStaged, StatusConfigured, StatusRunning} {
		if _, err := store.Update("run-state", UpdateRequest{Status: next}); err != nil {
			t.Fatalf("Update(%s) error: %v", next, err)
		}
	}

	if _, err := store.Update("run-state", UpdateRequest{Status: StatusCleaned}); !errors.Is(err, ErrInvalidStatusTransition) {
		t.Fatalf("RUNNING->CLEANED error = %v, want %v", err, ErrInvalidStatusTransition)
	}

	if _, err := store.Update("run-state", UpdateRequest{Status: StatusStopped}); err != nil {
		t.Fatalf("Update(STOPPED) error: %v", err)
	}
	if _, err := store.Update("run-state", UpdateRequest{Status: StatusCleaned}); err != nil {
		t.Fatalf("Update(CLEANED) error: %v", err)
	}
	if _, err := store.Update("run-state", UpdateRequest{Status: StatusRunning}); !errors.Is(err, ErrInvalidStatusTransition) {
		t.Fatalf("CLEANED->RUNNING error = %v, want %v", err, ErrInvalidStatusTransition)
	}
}

func TestRegistryMissingFileHandledSafely(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "missing-reg")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	if _, err := store.Get("run-01"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("Get on missing registry error = %v, want %v", err, ErrRunNotFound)
	}
	if _, err := store.Update("run-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("Update on missing registry error = %v, want %v", err, ErrRunNotFound)
	}
	recs, err := store.List()
	if err != nil {
		t.Fatalf("List on missing registry error = %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("List length = %d, want 0", len(recs))
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only operations should not create missing registry dir, stat err = %v", err)
	}
}

func TestRegistryDetectsCorruptJSONWithoutOverwriting(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		content []byte
	}{
		{name: "truncated json", content: []byte(`{"version": 1, "runs": {`)},
		{name: "empty file", content: []byte(``)},
		{name: "trailing garbage", content: []byte(`{"version": 1, "runs": {}}{"extra":1}`)},
		{name: "missing version", content: []byte(`{"runs": {}}`)},
		{name: "null version", content: []byte(`{"version": null, "runs": {}}`)},
		{name: "missing runs map", content: []byte(`{"version": 1}`)},
		{name: "unknown top-level field", content: []byte(`{"version": 1, "runs": {}, "unexpected": true}`)},
		{name: "unknown record field", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "CREATED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z", "bogus": 1}}}`)},
		{name: "unknown recovery field", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "QUARANTINED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:01Z", "recovery": {"reason": "x", "recordedAt": "2026-12-03T00:00:01Z", "extra": "bad"}}}}`)},
		{name: "invalid run id in file", content: []byte(`{"version": 1, "runs": {"../bad": {"runId": "../bad", "status": "CREATED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z"}}}`)},
		{name: "key and runId mismatch", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-02", "status": "CREATED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z"}}}`)},
		{name: "invalid status in file", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "NOPE", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z"}}}`)},
		{name: "zero createdAt", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "CREATED", "createdAt": "0001-01-01T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z"}}}`)},
		{name: "zero updatedAt", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "CREATED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "0001-01-01T00:00:00Z"}}}`)},
		{name: "updatedAt earlier than createdAt", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "CREATED", "createdAt": "2026-12-03T00:00:10Z", "updatedAt": "2026-12-03T00:00:05Z"}}}`)},
		{name: "recovery missing reason", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "QUARANTINED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:01Z", "recovery": {"reason": "   ", "recordedAt": "2026-12-03T00:00:01Z"}}}}`)},
		{name: "recovery zero recordedAt", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "QUARANTINED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:01Z", "recovery": {"reason": "oops", "recordedAt": "0001-01-01T00:00:00Z"}}}}`)},
		{name: "recovery recordedAt earlier than createdAt", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "QUARANTINED", "createdAt": "2026-12-03T00:00:10Z", "updatedAt": "2026-12-03T00:00:11Z", "recovery": {"reason": "oops", "recordedAt": "2026-12-03T00:00:05Z"}}}}`)},
		{name: "duplicate version keys", content: []byte(`{"version": 99, "version": 1, "runs": {}}`)},
		{name: "duplicate runs keys", content: []byte(`{"version": 1, "runs": {}, "runs": {"run-01": {"runId": "run-01", "status": "CREATED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z"}}}`)},
		{name: "case colliding status and STATUS", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "CREATED", "STATUS": "CLEANED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z"}}}`)},
		{name: "case colliding recovery Reason", content: []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "QUARANTINED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:01Z", "recovery": {"reason": "a", "Reason": "b", "recordedAt": "2026-12-03T00:00:01Z"}}}}`)},
		{name: "duplicate nested object keys", content: []byte(`{"version": 1, "runs": {}, "meta": {"inner": {"dup": 1, "dup": 2}}}`)},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "registry")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("MkdirAll error: %v", err)
			}
			store, err := NewStore(dir)
			if err != nil {
				t.Fatalf("NewStore error: %v", err)
			}
			if err := os.WriteFile(store.Path(), tc.content, 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}

			if _, err := store.Get("run-01"); !errors.Is(err, ErrCorruptRegistry) {
				t.Fatalf("Get error = %v, want %v", err, ErrCorruptRegistry)
			}
			if _, err := store.List(); !errors.Is(err, ErrCorruptRegistry) {
				t.Fatalf("List error = %v, want %v", err, ErrCorruptRegistry)
			}
			if _, err := store.Create("run-01"); !errors.Is(err, ErrCorruptRegistry) {
				t.Fatalf("Create error = %v, want %v", err, ErrCorruptRegistry)
			}
			if _, err := store.Update("run-01", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrCorruptRegistry) {
				t.Fatalf("Update error = %v, want %v", err, ErrCorruptRegistry)
			}

			after, err := os.ReadFile(store.Path())
			if err != nil {
				t.Fatalf("ReadFile error: %v", err)
			}
			if !bytes.Equal(after, tc.content) {
				t.Fatalf("corrupt registry file was modified: got %q, want %q", after, tc.content)
			}
		})
	}
}

func TestRegistryDetectsUnsupportedVersionWithoutOverwriting(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		content []byte
	}{
		{name: "v99 standard", content: []byte(`{"version": 99, "runs": {}}`)},
		{name: "v99 future fields", content: []byte(`{"version": 99, "runs": {"run-future": {"unknown": true}}, "futureMeta": 1}`)},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "registry")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("MkdirAll error: %v", err)
			}
			store, err := NewStore(dir)
			if err != nil {
				t.Fatalf("NewStore error: %v", err)
			}

			if err := os.WriteFile(store.Path(), tc.content, 0o600); err != nil {
				t.Fatalf("WriteFile error: %v", err)
			}

			if _, err := store.Get("run-01"); !errors.Is(err, ErrUnsupportedVersion) {
				t.Fatalf("Get error = %v, want %v", err, ErrUnsupportedVersion)
			}
			if _, err := store.List(); !errors.Is(err, ErrUnsupportedVersion) {
				t.Fatalf("List error = %v, want %v", err, ErrUnsupportedVersion)
			}
			if _, err := store.Create("run-01"); !errors.Is(err, ErrUnsupportedVersion) {
				t.Fatalf("Create error = %v, want %v", err, ErrUnsupportedVersion)
			}

			after, err := os.ReadFile(store.Path())
			if err != nil {
				t.Fatalf("ReadFile error: %v", err)
			}
			if !bytes.Equal(after, tc.content) {
				t.Fatalf("unsupported version file was modified: got %q, want %q", after, tc.content)
			}
		})
	}
}

func TestRegistryAtomicWriteFailurePreservesPreviousAndCleansTemp(t *testing.T) {
	t.Parallel()

	preRenameFailStages := []string{"createTemp", "write", "sync", "close", "rename"}
	for _, stage := range preRenameFailStages {
		stage := stage
		t.Run("fail_on_"+stage, func(t *testing.T) {
			t.Parallel()

			dir := filepath.Join(t.TempDir(), "registry")
			store, err := NewStore(dir)
			if err != nil {
				t.Fatalf("NewStore error: %v", err)
			}

			if _, err := store.Create("run-initial"); err != nil {
				t.Fatalf("initial Create error: %v", err)
			}
			validBefore, err := os.ReadFile(store.Path())
			if err != nil {
				t.Fatalf("ReadFile error: %v", err)
			}

			injectedErr := errors.New("injected atomic failure at " + stage)
			baseOps := defaultFileOps()
			store.ops = baseOps
			switch stage {
			case "createTemp":
				store.ops.createTemp = func(int, string) (*os.File, string, error) {
					return nil, "", injectedErr
				}
			case "write":
				store.ops.writeAll = func(f *os.File, data []byte) error {
					_, _ = f.Write(data[:min(len(data), 5)])
					return injectedErr
				}
			case "sync":
				store.ops.syncFile = func(*os.File) error {
					return injectedErr
				}
			case "close":
				store.ops.closeFile = func(f *os.File) error {
					_ = baseOps.closeFile(f)
					return injectedErr
				}
			case "rename":
				store.ops.rename = func(int, string, string, string) error {
					return injectedErr
				}
			}

			if _, err := store.Create("run-second"); !errors.Is(err, injectedErr) {
				t.Fatalf("Create error = %v, want %v", err, injectedErr)
			}

			store.ops = baseOps
			validAfter, err := os.ReadFile(store.Path())
			if err != nil {
				t.Fatalf("ReadFile after failure error: %v", err)
			}
			if !bytes.Equal(validAfter, validBefore) {
				t.Fatalf("previous valid registry changed after %s failure", stage)
			}

			if _, err := store.Get("run-second"); !errors.Is(err, ErrRunNotFound) {
				t.Fatalf("failed write should not persist run-second, got err = %v", err)
			}

			matches, err := filepath.Glob(filepath.Join(dir, ".registry-*.tmp"))
			if err != nil {
				t.Fatalf("Glob error: %v", err)
			}
			if len(matches) != 0 {
				t.Fatalf("temp files left behind after %s failure: %v", stage, matches)
			}
		})
	}

	t.Run("fail_on_syncDir_after_rename", func(t *testing.T) {
		t.Parallel()

		dir := filepath.Join(t.TempDir(), "registry")
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		if _, err := store.Create("run-initial"); err != nil {
			t.Fatalf("initial Create error: %v", err)
		}
		validBefore, err := os.ReadFile(store.Path())
		if err != nil {
			t.Fatalf("ReadFile error: %v", err)
		}

		injectedErr := errors.New("injected post-rename dir fsync failure")
		baseOps := defaultFileOps()
		store.ops = baseOps
		store.ops.syncDir = func(int, string) error {
			return injectedErr
		}

		_, err = store.Create("run-second")
		if !errors.Is(err, ErrPostRenameDirSync) || !errors.Is(err, injectedErr) {
			t.Fatalf("Create error = %v, want wrapped ErrPostRenameDirSync + injectedErr", err)
		}
		store.ops = baseOps

		afterBytes, err := os.ReadFile(store.Path())
		if err != nil {
			t.Fatalf("ReadFile after syncDir failure error: %v", err)
		}
		if bytes.Equal(afterBytes, validBefore) {
			t.Fatal("on-disk registry.json still reflects old state even though rename succeeded")
		}
		gotSecond, err := store.Get("run-second")
		if err != nil || gotSecond.Status != StatusCreated {
			t.Fatalf("expected run-second visible on disk after post-rename syncDir failure, got rec=%+v err=%v", gotSecond, err)
		}
		matches, err := filepath.Glob(filepath.Join(dir, ".registry-*.tmp"))
		if err != nil {
			t.Fatalf("Glob error: %v", err)
		}
		if len(matches) != 0 {
			t.Fatalf("temp files left behind after post-rename syncDir failure: %v", matches)
		}
	})
}

func TestRegistryTerminalStateImmutabilityAndTransitions(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	store, err := NewStore(filepath.Join(t.TempDir(), "registry"), WithClock(fixedClock(baseTime)))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	if _, err := store.Create("run-nonterm"); err != nil {
		t.Fatalf("Create error: %v", err)
	}
	r1, err := store.Update("run-nonterm", UpdateRequest{Status: StatusRunning, Error: strPtr("impossible")})
	if !errors.Is(err, ErrInvalidStatusTransition) {
		t.Fatalf("expected ErrInvalidStatusTransition, got rec=%+v err=%v", r1, err)
	}
	if _, err := store.Update("run-nonterm", UpdateRequest{Status: StatusStaged}); err != nil {
		t.Fatalf("CREATED->STAGED error: %v", err)
	}
	sameStaged, err := store.Update("run-nonterm", UpdateRequest{Status: StatusStaged, Error: strPtr("transient warn")})
	if err != nil || sameStaged.Error != "transient warn" {
		t.Fatalf("same-status non-terminal update error=%v rec=%+v", err, sameStaged)
	}
	cleared, err := store.Update("run-nonterm", UpdateRequest{ClearError: true})
	if err != nil || cleared.Error != "" {
		t.Fatalf("ClearError failed: err=%v rec=%+v", err, cleared)
	}
	if _, err := store.Update("run-nonterm", UpdateRequest{Status: StatusFailed, Error: strPtr("boom")}); err != nil {
		t.Fatalf("STAGED->FAILED error: %v", err)
	}
	if _, err := store.Update("run-nonterm", UpdateRequest{
		Status:   StatusQuarantined,
		Recovery: &RecoveryInfo{Reason: "ambiguous failure"},
	}); err != nil {
		t.Fatalf("FAILED->QUARANTINED error: %v", err)
	}
	cleaned, err := store.Update("run-nonterm", UpdateRequest{Status: StatusCleaned})
	if err != nil || cleaned.Status != StatusCleaned {
		t.Fatalf("QUARANTINED->CLEANED error: rec=%+v err=%v", cleaned, err)
	}

	if !IsTerminalStatus(StatusCleaned) {
		t.Fatal("expected IsTerminalStatus(StatusCleaned) == true")
	}
	if IsTerminalStatus(StatusFailed) || IsTerminalStatus(StatusQuarantined) {
		t.Fatal("expected non-terminal status for FAILED/QUARANTINED")
	}

	terminalAttempts := []UpdateRequest{
		{Status: StatusRunning},
		{Status: StatusCleaned},
		{Status: StatusCleaned, Error: strPtr("tamper")},
		{Error: strPtr("tamper")},
		{ClearError: true},
		{Recovery: &RecoveryInfo{Reason: "tamper"}},
		{},
	}
	for i, req := range terminalAttempts {
		if _, err := store.Update("run-nonterm", req); !errors.Is(err, ErrInvalidStatusTransition) {
			t.Fatalf("terminal update attempt %d (%+v) error = %v, want %v", i, req, err, ErrInvalidStatusTransition)
		}
	}

	gotAfter, err := store.Get("run-nonterm")
	if err != nil {
		t.Fatalf("Get after rejected terminal updates error: %v", err)
	}
	if !runRecordsEqual(gotAfter, cleaned) {
		t.Fatalf("terminal record mutated after rejected updates: got=%+v want=%+v", gotAfter, cleaned)
	}
}

func TestRegistryTimestampAndRecoveryValidation(t *testing.T) {
	t.Parallel()

	curTime := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	store, err := NewStore(filepath.Join(t.TempDir(), "registry"), WithClock(func() time.Time { return curTime }))
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	zeroStore, err := NewStore(filepath.Join(t.TempDir(), "zero-reg"), WithClock(func() time.Time { return time.Time{} }))
	if err != nil {
		t.Fatalf("NewStore zeroStore error: %v", err)
	}
	if _, err := zeroStore.Create("run-zero"); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("Create with zero clock error = %v, want %v", err, ErrInvalidTimestamp)
	}

	created, err := store.Create("run-ts")
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}

	if _, err := store.Update("run-ts", UpdateRequest{
		Status:   StatusQuarantined,
		Recovery: &RecoveryInfo{Reason: "   "},
	}); !errors.Is(err, ErrInvalidRecovery) {
		t.Fatalf("empty recovery reason error = %v, want %v", err, ErrInvalidRecovery)
	}

	if _, err := store.Update("run-ts", UpdateRequest{
		Status: StatusQuarantined,
		Recovery: &RecoveryInfo{
			Reason:     "bad time",
			RecordedAt: created.CreatedAt.Add(-time.Second),
		},
	}); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("regressing recovery RecordedAt error = %v, want %v", err, ErrInvalidTimestamp)
	}

	curTime = created.CreatedAt.Add(-time.Second)
	if _, err := store.Update("run-ts", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("Update clock before CreatedAt error = %v, want %v", err, ErrInvalidTimestamp)
	}

	curTime = time.Time{}
	if _, err := store.Update("run-ts", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("Update zero clock error = %v, want %v", err, ErrInvalidTimestamp)
	}

	curTime = created.CreatedAt.Add(time.Second)
	got, err := store.Update("run-ts", UpdateRequest{Status: StatusStaged})
	if err != nil || got.Status != StatusStaged {
		t.Fatalf("expected clean update after rejections, got=%+v err=%v", got, err)
	}

	curTime = created.CreatedAt.Add(500 * time.Millisecond)
	if _, err := store.Update("run-ts", UpdateRequest{Status: StatusConfigured}); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("Update clock before previous UpdatedAt error = %v, want %v", err, ErrInvalidTimestamp)
	}
	stillStaged, err := store.Get("run-ts")
	if err != nil || stillStaged.Status != StatusStaged || !stillStaged.UpdatedAt.Equal(got.UpdatedAt) {
		t.Fatalf("rejected backward UpdatedAt modified record: got=%+v err=%v", stillStaged, err)
	}

	curTime = created.CreatedAt.Add(2 * time.Second)
	gotConfigured, err := store.Update("run-ts", UpdateRequest{Status: StatusConfigured})
	if err != nil || gotConfigured.Status != StatusConfigured || !gotConfigured.UpdatedAt.Equal(curTime) {
		t.Fatalf("expected valid monotonic update after rejection, got=%+v err=%v", gotConfigured, err)
	}
}

func TestRegistryMaxFileSizeEnforcement(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "registry")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll error: %v", err)
	}
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}
	store.maxFileBytes = 128

	oversized := []byte(`{"version": 1, "runs": {"run-big": {"runId": "run-big", "status": "CREATED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:00Z", "error": "` + strings.Repeat("A", 200) + `"}}}`)
	if err := os.WriteFile(store.Path(), oversized, 0o600); err != nil {
		t.Fatalf("WriteFile error: %v", err)
	}

	if _, err := store.Get("run-big"); !errors.Is(err, ErrRegistryTooLarge) {
		t.Fatalf("Get oversized error = %v, want %v", err, ErrRegistryTooLarge)
	}
	if _, err := store.List(); !errors.Is(err, ErrRegistryTooLarge) {
		t.Fatalf("List oversized error = %v, want %v", err, ErrRegistryTooLarge)
	}
	if _, err := store.Create("run-new"); !errors.Is(err, ErrRegistryTooLarge) {
		t.Fatalf("Create oversized error = %v, want %v", err, ErrRegistryTooLarge)
	}
	if _, err := store.Update("run-big", UpdateRequest{Status: StatusStaged}); !errors.Is(err, ErrRegistryTooLarge) {
		t.Fatalf("Update oversized error = %v, want %v", err, ErrRegistryTooLarge)
	}

	defaultDir := filepath.Join(t.TempDir(), "default-max-reg")
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatalf("MkdirAll defaultDir error: %v", err)
	}
	defaultStore, err := NewStore(defaultDir)
	if err != nil {
		t.Fatalf("NewStore defaultStore error: %v", err)
	}
	huge := make([]byte, DefaultMaxRegistryFileBytes+1)
	copy(huge, `{"version": 1, "runs": {"run-huge": {"error": "`)
	for i := len(`{"version": 1, "runs": {"run-huge": {"error": "`); i < len(huge); i++ {
		huge[i] = 'X'
	}
	if err := os.WriteFile(defaultStore.Path(), huge, 0o600); err != nil {
		t.Fatalf("WriteFile huge error: %v", err)
	}
	if _, err := defaultStore.Get("run-huge"); !errors.Is(err, ErrRegistryTooLarge) {
		t.Fatalf("Get exceeding DefaultMaxRegistryFileBytes error = %v, want %v", err, ErrRegistryTooLarge)
	}

	// Write-path size limit enforcement (exact boundary succeeds; 1 byte over fails before temp creation).
	t.Run("write_limit_exact_and_one_byte_over_rejected_before_temp", func(t *testing.T) {
		t.Parallel()

		writeDir := filepath.Join(t.TempDir(), "write-limit-reg")
		baseTime := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
		curTime := baseTime
		wStore, err := NewStore(writeDir, WithClock(func() time.Time { return curTime }))
		if err != nil {
			t.Fatalf("NewStore(writeDir) error: %v", err)
		}

		encodedLen := func(reg RegistryFile) int64 {
			b, mErr := json.MarshalIndent(reg, "", "  ")
			if mErr != nil {
				t.Fatalf("MarshalIndent helper error: %v", mErr)
			}
			return int64(len(b) + 1) // + '\n' appended by saveLockedPlatform
		}

		// 1. Exact boundary on Create succeeds.
		rec1 := RunRecord{RunID: "run-w1", Status: StatusCreated, CreatedAt: curTime, UpdatedAt: curTime}
		exactCreate1 := encodedLen(RegistryFile{Version: CurrentSchemaVersion, Runs: map[string]RunRecord{"run-w1": rec1}})
		wStore.maxFileBytes = exactCreate1

		var createTempCalls int
		origOps := wStore.ops
		wStore.ops.createTemp = func(dirFD int, dirPath string) (*os.File, string, error) {
			createTempCalls++
			return origOps.createTemp(dirFD, dirPath)
		}

		if _, err := wStore.Create("run-w1"); err != nil {
			t.Fatalf("Create at exact maxFileBytes=%d error: %v", exactCreate1, err)
		}
		if createTempCalls != 1 {
			t.Fatalf("createTempCalls after exact Create = %d, want 1", createTempCalls)
		}
		bytesAfter1, err := os.ReadFile(wStore.Path())
		if err != nil || int64(len(bytesAfter1)) != exactCreate1 {
			t.Fatalf("on-disk size = %d (err=%v), want exact %d", len(bytesAfter1), err, exactCreate1)
		}

		// 2. Exact boundary on Update succeeds.
		curTime = baseTime.Add(time.Second)
		rec1Staged := RunRecord{RunID: "run-w1", Status: StatusStaged, CreatedAt: rec1.CreatedAt, UpdatedAt: curTime, Error: "1234"}
		exactUpdate := encodedLen(RegistryFile{Version: CurrentSchemaVersion, Runs: map[string]RunRecord{"run-w1": rec1Staged}})
		wStore.maxFileBytes = exactUpdate
		createTempCalls = 0
		if _, err := wStore.Update("run-w1", UpdateRequest{Status: StatusStaged, Error: strPtr("1234")}); err != nil {
			t.Fatalf("Update at exact maxFileBytes=%d error: %v", exactUpdate, err)
		}
		if createTempCalls != 1 {
			t.Fatalf("createTempCalls after exact Update = %d, want 1", createTempCalls)
		}
		bytesBeforeReject, err := os.ReadFile(wStore.Path())
		if err != nil || int64(len(bytesBeforeReject)) != exactUpdate {
			t.Fatalf("on-disk size after exact Update = %d (err=%v), want %d", len(bytesBeforeReject), err, exactUpdate)
		}

		// 3. One byte over limit on Update rejected cleanly before creating a temp file.
		curTime = baseTime.Add(2 * time.Second)
		rec1Configured := RunRecord{RunID: "run-w1", Status: StatusConfigured, CreatedAt: rec1.CreatedAt, UpdatedAt: curTime, Error: "12345"}
		exactNextUpdate := encodedLen(RegistryFile{Version: CurrentSchemaVersion, Runs: map[string]RunRecord{"run-w1": rec1Configured}})
		wStore.maxFileBytes = exactNextUpdate - 1 // exactNextUpdate == maxFileBytes + 1 (>= exactUpdate)
		createTempCalls = 0
		if _, err := wStore.Update("run-w1", UpdateRequest{Status: StatusConfigured, Error: strPtr("12345")}); !errors.Is(err, ErrRegistryTooLarge) {
			t.Fatalf("Update 1 byte above limit error = %v, want %v", err, ErrRegistryTooLarge)
		}
		if createTempCalls != 0 {
			t.Fatalf("Update over limit must fail before createTemp, got %d createTemp calls", createTempCalls)
		}
		if matches, _ := filepath.Glob(filepath.Join(writeDir, ".registry-*.tmp")); len(matches) != 0 {
			t.Fatalf("expected 0 leftover temp files after rejected Update, found %v", matches)
		}
		bytesAfterRejectUpdate, err := os.ReadFile(wStore.Path())
		if err != nil || !bytes.Equal(bytesAfterRejectUpdate, bytesBeforeReject) {
			t.Fatalf("registry.json altered after rejected Update")
		}
		if got, gErr := wStore.Get("run-w1"); gErr != nil || got.Status != StatusStaged || got.Error != "1234" {
			t.Fatalf("prior state corrupted after rejected Update: got=%+v err=%v", got, gErr)
		}

		// 4. One byte over limit on Create rejected cleanly before creating a temp file.
		curTime = baseTime.Add(3 * time.Second)
		rec2 := RunRecord{RunID: "run-w2", Status: StatusCreated, CreatedAt: curTime, UpdatedAt: curTime}
		exactCreate2 := encodedLen(RegistryFile{
			Version: CurrentSchemaVersion,
			Runs:    map[string]RunRecord{"run-w1": rec1Staged, "run-w2": rec2},
		})
		wStore.maxFileBytes = exactCreate2 - 1 // exactCreate2 == maxFileBytes + 1 (>= len(bytesBeforeReject))
		createTempCalls = 0
		if _, err := wStore.Create("run-w2"); !errors.Is(err, ErrRegistryTooLarge) {
			t.Fatalf("Create 1 byte above limit error = %v, want %v", err, ErrRegistryTooLarge)
		}
		if createTempCalls != 0 {
			t.Fatalf("Create over limit must fail before createTemp, got %d createTemp calls", createTempCalls)
		}
		if matches, _ := filepath.Glob(filepath.Join(writeDir, ".registry-*.tmp")); len(matches) != 0 {
			t.Fatalf("expected 0 leftover temp files after rejected Create, found %v", matches)
		}
		bytesAfterRejectCreate, err := os.ReadFile(wStore.Path())
		if err != nil || !bytes.Equal(bytesAfterRejectCreate, bytesBeforeReject) {
			t.Fatalf("registry.json altered after rejected Create")
		}
		if _, gErr := wStore.Get("run-w2"); !errors.Is(gErr, ErrRunNotFound) {
			t.Fatalf("rejected Create should not persist run-w2, got err=%v", gErr)
		}
		if got, gErr := wStore.Get("run-w1"); gErr != nil || got.Status != StatusStaged {
			t.Fatalf("run-w1 altered after rejected Create: got=%+v err=%v", got, gErr)
		}
	})
}

func TestRegistryCrashRecoveryAndTempFiles(t *testing.T) {
	t.Parallel()

	// Case 1: Missing live registry.json -> valid temp file is ambiguous and NEVER auto-promoted.
	t.Run("missing_live_registry_preserves_ambiguous_temp", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "registry")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("MkdirAll error: %v", err)
		}
		store, err := NewStore(dir)
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}

		unpromotedTmp := filepath.Join(dir, ".registry-uncommitted01.tmp")
		tmpJSON := []byte(`{"version": 1, "runs": {"run-uncommitted": {"runId": "run-uncommitted", "status": "CREATED", "createdAt": "2026-12-03T10:00:00Z", "updatedAt": "2026-12-03T10:00:00Z"}}}`)
		if err := os.WriteFile(unpromotedTmp, tmpJSON, 0o600); err != nil {
			t.Fatalf("WriteFile unpromotedTmp error: %v", err)
		}

		report, err := store.Recover()
		if err != nil {
			t.Fatalf("Recover error: %v", err)
		}
		if len(report.CleanedTempFiles) != 0 || len(report.PreservedTempFiles) != 1 || report.PreservedTempFiles[0] != ".registry-uncommitted01.tmp" {
			t.Fatalf("expected ambiguous temp preserved, got %+v", report)
		}
		if _, err := os.Lstat(store.Path()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("temp file must never be auto-promoted to registry.json: %v", err)
		}
		if _, err := store.Get("run-uncommitted"); !errors.Is(err, ErrRunNotFound) {
			t.Fatalf("Get should still return ErrRunNotFound, got %v", err)
		}
		if _, err := os.Lstat(unpromotedTmp); err != nil {
			t.Fatalf("ambiguous temp file must remain on disk: %v", err)
		}
	})

	// Case 2: Exact T1/T2 counterexample — live starts CREATED, uncommitted temp captures
	// QUARANTINED with RecoveryInfo at T1, live advances to CLEANED at T2 > T1 without recovery metadata.
	// Recover() MUST NOT delete the T1 QUARANTINED temp snapshot merely via DAG reachability.
	t.Run("t1_quarantined_recovery_preserved_when_live_cleaned_at_t2", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "registry")
		t0 := time.Date(2026, 12, 4, 11, 0, 0, 0, time.UTC)
		t1 := t0.Add(10 * time.Second)
		t2 := t0.Add(20 * time.Second)
		cur := t0
		store, err := NewStore(dir, WithClock(func() time.Time { return cur }))
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}

		created, err := store.Create("run-t1t2")
		if err != nil {
			t.Fatalf("Create error: %v", err)
		}
		if created.Status != StatusCreated {
			t.Fatalf("expected StatusCreated, got %+v", created)
		}

		quarantinedTmpName := ".registry-t1-quarantined.tmp"
		quarantinedTmpPath := filepath.Join(dir, quarantinedTmpName)
		quarantinedJSON := []byte(fmt.Sprintf(
			`{"version":1,"runs":{"run-t1t2":{"runId":"run-t1t2","status":"QUARANTINED","createdAt":%q,"updatedAt":%q,"error":"rootfs integrity mismatch","recovery":{"reason":"suspicious guest write","quarantineDir":".quarantine/run-t1t2-001","recordedAt":%q,"operatorNote":"retain forensic artifact"}}}}`,
			t0.Format(time.RFC3339Nano),
			t1.Format(time.RFC3339Nano),
			t1.Format(time.RFC3339Nano),
		))
		if err := os.WriteFile(quarantinedTmpPath, quarantinedJSON, 0o600); err != nil {
			t.Fatalf("WriteFile quarantinedTmpPath error: %v", err)
		}

		// Live record never committed QUARANTINED and instead moved directly CREATED -> CLEANED at T2 > T1.
		cur = t2
		cleaned, err := store.Update("run-t1t2", UpdateRequest{Status: StatusCleaned})
		if err != nil {
			t.Fatalf("Update CLEANED at T2 error: %v", err)
		}
		if cleaned.Status != StatusCleaned || cleaned.Recovery != nil || !cleaned.UpdatedAt.Equal(t2) {
			t.Fatalf("unexpected live cleaned state: %+v", cleaned)
		}

		findings, err := store.InspectTempFiles()
		if err != nil {
			t.Fatalf("InspectTempFiles error: %v", err)
		}
		if len(findings) != 1 || findings[0].Name != quarantinedTmpName || findings[0].Status != TempPreservedAmbiguous {
			t.Fatalf("InspectTempFiles got %+v, want 1 %s finding for %s", findings, TempPreservedAmbiguous, quarantinedTmpName)
		}

		report1, err := store.Recover()
		if err != nil {
			t.Fatalf("first Recover error: %v", err)
		}
		if len(report1.CleanedTempFiles) != 0 {
			t.Fatalf("Recover must NOT delete T1 QUARANTINED temp snapshot, cleaned = %+v", report1.CleanedTempFiles)
		}
		if len(report1.PreservedTempFiles) != 1 || report1.PreservedTempFiles[0] != quarantinedTmpName {
			t.Fatalf("expected preserved = [%s], got %+v", quarantinedTmpName, report1.PreservedTempFiles)
		}
		if len(report1.TempFiles) != 1 || report1.TempFiles[0].Status != TempPreservedAmbiguous {
			t.Fatalf("expected TempFileStatus %s, got %+v", TempPreservedAmbiguous, report1.TempFiles)
		}
		if _, err := os.Lstat(quarantinedTmpPath); err != nil {
			t.Fatalf("T1 QUARANTINED temp file must survive Recover: %v", err)
		}
		preservedBytes, err := os.ReadFile(quarantinedTmpPath)
		if err != nil || !bytes.Equal(preservedBytes, quarantinedJSON) {
			t.Fatalf("preserved temp file contents changed: err=%v got=%q", err, preservedBytes)
		}

		liveAfter, err := store.Get("run-t1t2")
		if err != nil || liveAfter.Status != StatusCleaned || liveAfter.Recovery != nil || liveAfter.Error != "" {
			t.Fatalf("live record mutated or temp auto-promoted: got=%+v err=%v", liveAfter, err)
		}

		report2, err := store.Recover()
		if err != nil {
			t.Fatalf("second Recover error: %v", err)
		}
		if len(report2.CleanedTempFiles) != 0 || len(report2.PreservedTempFiles) != 1 || report2.PreservedTempFiles[0] != quarantinedTmpName {
			t.Fatalf("second Recover not idempotent: %+v", report2)
		}
	})

	// Case 3: Mixed temp files — all differing snapshots (including earlier STAGED vs live CONFIGURED)
	// are preserved safely, while only exact duplicate of committed live registry.json is cleaned.
	t.Run("mixed_temp_files_idempotent_recovery", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "registry")
		baseTime := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
		store, err := NewStore(dir, WithClock(fixedClock(baseTime)))
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}

		created, err := store.Create("run-live")
		if err != nil {
			t.Fatalf("Create error: %v", err)
		}
		if _, err := store.Update("run-live", UpdateRequest{Status: StatusStaged}); err != nil {
			t.Fatalf("Update STAGED error: %v", err)
		}
		configured, err := store.Update("run-live", UpdateRequest{Status: StatusConfigured})
		if err != nil {
			t.Fatalf("Update CONFIGURED error: %v", err)
		}
		liveBytesBefore, err := os.ReadFile(store.Path())
		if err != nil {
			t.Fatalf("ReadFile live error: %v", err)
		}

		writeTmp := func(name string, data []byte) string {
			p := filepath.Join(dir, name)
			if wErr := os.WriteFile(p, data, 0o600); wErr != nil {
				t.Fatalf("WriteFile %s error: %v", name, wErr)
			}
			return p
		}

		emptyPath := writeTmp(".registry-01empty.tmp", []byte(``))
		corruptPath := writeTmp(".registry-02corrupt.tmp", []byte(`{"version": 1, "runs": {`))
		extraRunPath := writeTmp(".registry-03extra-run.tmp", []byte(`{"version": 1, "runs": {"run-live": {"runId": "run-live", "status": "CREATED", "createdAt": "2026-12-03T11:00:00Z", "updatedAt": "2026-12-03T11:00:00Z"}, "run-ghost": {"runId": "run-ghost", "status": "CREATED", "createdAt": "2026-12-03T11:00:00Z", "updatedAt": "2026-12-03T11:00:00Z"}}}`))
		newerPath := writeTmp(".registry-04newer.tmp", []byte(fmt.Sprintf(`{"version": 1, "runs": {"run-live": {"runId": "run-live", "status": "RUNNING", "createdAt": %q, "updatedAt": %q}}}`, created.CreatedAt.Format(time.RFC3339), baseTime.Add(10*time.Second).Format(time.RFC3339))))
		earlierStagedPath := writeTmp(".registry-05earlier-staged.tmp", []byte(fmt.Sprintf(`{"version": 1, "runs": {"run-live": {"runId": "run-live", "status": "STAGED", "createdAt": %q, "updatedAt": %q}}}`, created.CreatedAt.Format(time.RFC3339), baseTime.Add(time.Second).Format(time.RFC3339))))
		exactDupPath := writeTmp(".registry-06exactdup.tmp", []byte(fmt.Sprintf(`{"version": 1, "runs": {"run-live": {"runId": "run-live", "status": "CONFIGURED", "createdAt": %q, "updatedAt": %q}}}`, configured.CreatedAt.Format(time.RFC3339Nano), configured.UpdatedAt.Format(time.RFC3339Nano))))

		findings, err := store.InspectTempFiles()
		if err != nil {
			t.Fatalf("InspectTempFiles error: %v", err)
		}
		if len(findings) != 6 {
			t.Fatalf("expected 6 temp findings, got %d: %+v", len(findings), findings)
		}
		if _, err := os.Lstat(exactDupPath); err != nil {
			t.Fatalf("InspectTempFiles must not delete any temp file: %v", err)
		}

		report1, err := store.Recover()
		if err != nil {
			t.Fatalf("first Recover error: %v", err)
		}
		if len(report1.CleanedTempFiles) != 1 || report1.CleanedTempFiles[0] != ".registry-06exactdup.tmp" {
			t.Fatalf("expected only .registry-06exactdup.tmp cleaned, got %+v", report1.CleanedTempFiles)
		}
		if len(report1.PreservedTempFiles) != 5 {
			t.Fatalf("expected 5 preserved temp files, got %+v", report1.PreservedTempFiles)
		}
		if _, err := os.Lstat(exactDupPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("exact duplicate temp file should have been removed: %v", err)
		}
		for _, keep := range []string{emptyPath, corruptPath, extraRunPath, newerPath, earlierStagedPath} {
			if _, err := os.Lstat(keep); err != nil {
				t.Fatalf("preserved temp artifact %q missing: %v", keep, err)
			}
		}

		report2, err := store.Recover()
		if err != nil {
			t.Fatalf("second Recover error: %v", err)
		}
		if len(report2.CleanedTempFiles) != 0 || len(report2.PreservedTempFiles) != 5 {
			t.Fatalf("second Recover not idempotent: %+v", report2)
		}
		liveBytesAfter, err := os.ReadFile(store.Path())
		if err != nil || !bytes.Equal(liveBytesAfter, liveBytesBefore) {
			t.Fatalf("Recover unexpectedly modified live registry.json")
		}
	})

	// Case 4: Equal-timestamp temp snapshot with differing record preserved;
	// non-identical branching transitions across Store operations are also preserved,
	// while exact match is cleaned.
	t.Run("all_differing_transitions_preserved_only_exact_match_cleaned", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "registry")
		baseTime := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
		store, err := NewStore(dir, WithClock(fixedClock(baseTime)))
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}

		created, err := store.Create("run-eq")
		if err != nil {
			t.Fatalf("Create error: %v", err)
		}
		if _, err := store.Update("run-eq", UpdateRequest{Status: StatusStaged}); err != nil {
			t.Fatalf("Update STAGED error: %v", err)
		}
		liveConfigured, err := store.Update("run-eq", UpdateRequest{Status: StatusConfigured})
		if err != nil {
			t.Fatalf("Update CONFIGURED error: %v", err)
		}
		// Advance another run to STOPPED and a third run to CLEANED so multiple branching paths exist.
		c2, err := store.Create("run-stop")
		if err != nil {
			t.Fatalf("Create run-stop error: %v", err)
		}
		for _, st := range []Status{StatusStaged, StatusConfigured, StatusRunning, StatusStopped} {
			if _, err := store.Update("run-stop", UpdateRequest{Status: st}); err != nil {
				t.Fatalf("Update run-stop %s error: %v", st, err)
			}
		}
		c3, err := store.Create("run-failclean")
		if err != nil {
			t.Fatalf("Create run-failclean error: %v", err)
		}
		if _, err := store.Update("run-failclean", UpdateRequest{Status: StatusCleaned}); err != nil {
			t.Fatalf("Update run-failclean CLEANED error: %v", err)
		}

		liveBytes, err := os.ReadFile(store.Path())
		if err != nil {
			t.Fatalf("ReadFile liveBytes error: %v", err)
		}

		// 1. Same UpdatedAt as liveConfigured, differing only in status (STAGED vs CONFIGURED).
		diffStatusTmp := filepath.Join(dir, ".registry-same-ts-diff-status.tmp")
		diffStatusJSON := []byte(fmt.Sprintf(`{"version": 1, "runs": {"run-eq": {"runId": "run-eq", "status": "STAGED", "createdAt": %q, "updatedAt": %q}}}`, created.CreatedAt.Format(time.RFC3339Nano), liveConfigured.UpdatedAt.Format(time.RFC3339Nano)))
		if err := os.WriteFile(diffStatusTmp, diffStatusJSON, 0o600); err != nil {
			t.Fatalf("WriteFile diffStatusTmp error: %v", err)
		}
		// 2. FAILED with uncommitted Error at T1 when live run-failclean moved CREATED->CLEANED.
		failedTmp := filepath.Join(dir, ".registry-failed-uncommitted.tmp")
		failedJSON := []byte(fmt.Sprintf(`{"version": 1, "runs": {"run-failclean": {"runId": "run-failclean", "status": "FAILED", "createdAt": %q, "updatedAt": %q, "error": "oom panic"}}}`, c3.CreatedAt.Format(time.RFC3339Nano), c3.CreatedAt.Add(time.Second).Format(time.RFC3339Nano)))
		if err := os.WriteFile(failedTmp, failedJSON, 0o600); err != nil {
			t.Fatalf("WriteFile failedTmp error: %v", err)
		}
		// 3. STOPPING at T1 when live run-stop bypassed STOPPING (RUNNING->STOPPED).
		stoppingTmp := filepath.Join(dir, ".registry-stopping-branch.tmp")
		stoppingJSON := []byte(fmt.Sprintf(`{"version": 1, "runs": {"run-stop": {"runId": "run-stop", "status": "STOPPING", "createdAt": %q, "updatedAt": %q}}}`, c2.CreatedAt.Format(time.RFC3339Nano), c2.CreatedAt.Add(time.Second).Format(time.RFC3339Nano)))
		if err := os.WriteFile(stoppingTmp, stoppingJSON, 0o600); err != nil {
			t.Fatalf("WriteFile stoppingTmp error: %v", err)
		}
		// 4. Exact replica of full live registry -> cleaned.
		exactMatchTmp := filepath.Join(dir, ".registry-exact-live-replica.tmp")
		if err := os.WriteFile(exactMatchTmp, liveBytes, 0o600); err != nil {
			t.Fatalf("WriteFile exactMatchTmp error: %v", err)
		}

		findings, err := store.InspectTempFiles()
		if err != nil {
			t.Fatalf("InspectTempFiles error: %v", err)
		}
		if len(findings) != 4 {
			t.Fatalf("expected 4 findings, got %+v", findings)
		}
		for _, f := range findings {
			if f.Status != TempPreservedAmbiguous {
				t.Fatalf("expected %s during read-only InspectTempFiles, got %+v", TempPreservedAmbiguous, f)
			}
		}

		report, err := store.Recover()
		if err != nil {
			t.Fatalf("Recover error: %v", err)
		}
		if len(report.CleanedTempFiles) != 1 || report.CleanedTempFiles[0] != ".registry-exact-live-replica.tmp" {
			t.Fatalf("expected only exact-live-replica cleaned, got %+v", report)
		}
		if len(report.PreservedTempFiles) != 3 {
			t.Fatalf("expected 3 differing temp files preserved, got %+v", report)
		}
		for _, keep := range []string{diffStatusTmp, failedTmp, stoppingTmp} {
			if _, err := os.Lstat(keep); err != nil {
				t.Fatalf("preserved temp %q missing after Recover: %v", keep, err)
			}
		}
		if _, err := os.Lstat(exactMatchTmp); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("exact-live-replica temp should have been removed: %v", err)
		}
	})

	// Case 5: Malformed duplicate-key / case-colliding temporary snapshots are rejected by schema
	// validation, preserved safely without promotion or deletion, and kept idempotent.
	t.Run("malformed_duplicate_and_case_colliding_temps_preserved", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "registry")
		baseTime := time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)
		store, err := NewStore(dir, WithClock(fixedClock(baseTime)))
		if err != nil {
			t.Fatalf("NewStore error: %v", err)
		}
		created, err := store.Create("run-mal")
		if err != nil {
			t.Fatalf("Create error: %v", err)
		}
		liveBytes, err := os.ReadFile(store.Path())
		if err != nil {
			t.Fatalf("ReadFile liveBytes error: %v", err)
		}

		dupVerPath := filepath.Join(dir, ".registry-dup-version.tmp")
		dupRunsPath := filepath.Join(dir, ".registry-dup-runs.tmp")
		caseStatusPath := filepath.Join(dir, ".registry-case-status.tmp")
		caseRecoveryPath := filepath.Join(dir, ".registry-case-recovery.tmp")

		ts := created.CreatedAt.Format(time.RFC3339Nano)
		for p, body := range map[string]string{
			dupVerPath:       fmt.Sprintf(`{"version":99,"version":1,"runs":{"run-mal":{"runId":"run-mal","status":"CREATED","createdAt":%q,"updatedAt":%q}}}`, ts, ts),
			dupRunsPath:      fmt.Sprintf(`{"version":1,"runs":{},"runs":{"run-mal":{"runId":"run-mal","status":"CREATED","createdAt":%q,"updatedAt":%q}}}`, ts, ts),
			caseStatusPath:   fmt.Sprintf(`{"version":1,"runs":{"run-mal":{"runId":"run-mal","status":"CREATED","STATUS":"CREATED","createdAt":%q,"updatedAt":%q}}}`, ts, ts),
			caseRecoveryPath: fmt.Sprintf(`{"version":1,"runs":{"run-mal":{"runId":"run-mal","status":"QUARANTINED","createdAt":%q,"updatedAt":%q,"recovery":{"reason":"ok","Reason":"dup","recordedAt":%q}}}}`, ts, ts, ts),
		} {
			if wErr := os.WriteFile(p, []byte(body), 0o600); wErr != nil {
				t.Fatalf("WriteFile %s error: %v", p, wErr)
			}
		}

		findings, err := store.InspectTempFiles()
		if err != nil {
			t.Fatalf("InspectTempFiles error: %v", err)
		}
		if len(findings) != 4 {
			t.Fatalf("expected 4 findings, got %+v", findings)
		}
		for _, f := range findings {
			if f.Status != TempPreservedCorrupt {
				t.Fatalf("malformed temp %s status = %s, want %s (%+v)", f.Name, f.Status, TempPreservedCorrupt, f)
			}
		}

		rep1, err := store.Recover()
		if err != nil {
			t.Fatalf("Recover error: %v", err)
		}
		if len(rep1.CleanedTempFiles) != 0 || len(rep1.PreservedTempFiles) != 4 {
			t.Fatalf("expected 0 cleaned and 4 preserved malformed temps, got %+v", rep1)
		}
		for _, p := range []string{dupVerPath, dupRunsPath, caseStatusPath, caseRecoveryPath} {
			if _, sErr := os.Lstat(p); sErr != nil {
				t.Fatalf("malformed temp %q should remain preserved on disk: %v", p, sErr)
			}
		}

		rep2, err := store.Recover()
		if err != nil {
			t.Fatalf("second Recover error: %v", err)
		}
		if len(rep2.CleanedTempFiles) != 0 || len(rep2.PreservedTempFiles) != 4 {
			t.Fatalf("second Recover not idempotent: %+v", rep2)
		}
		afterLive, err := os.ReadFile(store.Path())
		if err != nil || !bytes.Equal(afterLive, liveBytes) {
			t.Fatalf("live registry.json modified during Recover of malformed temps")
		}
	})
}

func TestRegistryConcurrentOperations(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "registry")
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore error: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			runID := fmt.Sprintf("concurrent-run-%02d", i)
			if _, err := store.Create(runID); err != nil {
				errs <- fmt.Errorf("create %s: %w", runID, err)
				return
			}
			if _, err := store.Update(runID, UpdateRequest{Status: StatusStaged}); err != nil {
				errs <- fmt.Errorf("update %s: %w", runID, err)
				return
			}
			if _, err := store.Get(runID); err != nil {
				errs <- fmt.Errorf("get %s: %w", runID, err)
				return
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}

	all, err := store.List()
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	if len(all) != workers {
		t.Fatalf("List len = %d, want %d", len(all), workers)
	}
	for _, rec := range all {
		if rec.Status != StatusStaged {
			t.Fatalf("record %s status = %s, want %s", rec.RunID, rec.Status, StatusStaged)
		}
	}
}
