package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func strPtr(s string) *string {
	return &s
}

func fixedClock(start time.Time) func() time.Time {
	var mu sync.Mutex
	cur := start
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t := cur
		cur = cur.Add(time.Second)
		return t
	}
}

func TestRegistryStatusHelpers(t *testing.T) {
	t.Parallel()

	valid := []Status{
		StatusCreated,
		StatusStaged,
		StatusConfigured,
		StatusRunning,
		StatusStopping,
		StatusStopped,
		StatusCleaned,
		StatusFailed,
		StatusQuarantined,
	}
	for _, st := range valid {
		if !IsValidStatus(st) {
			t.Fatalf("expected IsValidStatus(%q) == true", st)
		}
		if (st == StatusCleaned) != IsTerminalStatus(st) {
			t.Fatalf("IsTerminalStatus(%q) = %v, want %v", st, IsTerminalStatus(st), st == StatusCleaned)
		}
	}
	if IsValidStatus(Status("UNKNOWN")) || IsTerminalStatus(Status("UNKNOWN")) {
		t.Fatal("expected unknown status to be invalid and non-terminal")
	}
	if !CanTransition(StatusCreated, StatusStaged) ||
		!CanTransition(StatusQuarantined, StatusCleaned) ||
		CanTransition(StatusCreated, StatusRunning) ||
		CanTransition(StatusCleaned, StatusCleaned) ||
		CanTransition(StatusCleaned, StatusFailed) {
		t.Fatal("unexpected CanTransition matrix behavior")
	}
}

func TestRegistryNewStoreValidationAndPath(t *testing.T) {
	t.Parallel()

	if _, err := NewStore(""); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewStore empty error = %v, want %v", err, ErrInvalidBaseDir)
	}
	if _, err := NewStore("   "); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewStore whitespace error = %v, want %v", err, ErrInvalidBaseDir)
	}
	if _, err := NewStore(string(filepath.Separator)); !errors.Is(err, ErrInvalidBaseDir) {
		t.Fatalf("NewStore root error = %v, want %v", err, ErrInvalidBaseDir)
	}

	dir := filepath.Join(t.TempDir(), "nonexistent-reg-dir")
	customTime := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	store, err := NewStore(dir, WithClock(func() time.Time { return customTime }))
	if err != nil {
		t.Fatalf("NewStore valid path error: %v", err)
	}
	if got, want := store.Path(), filepath.Join(dir, DefaultRegistryFilename); got != want {
		t.Fatalf("store.Path() = %q, want %q", got, want)
	}
	if _, statErr := os.Lstat(dir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("NewStore should not create missing dir, Lstat err = %v", statErr)
	}
}

func TestRegistryValidateRegistryBytes(t *testing.T) {
	t.Parallel()

	validJSON := []byte(`{"version": 1, "runs": {"run-01": {"runId": "run-01", "status": "QUARANTINED", "createdAt": "2026-12-03T00:00:00Z", "updatedAt": "2026-12-03T00:00:01Z", "error": "warn {\"k\":1,\"k\":2}", "recovery": {"reason": "corrupt", "quarantineDir": ".quarantine/run-01", "recordedAt": "2026-12-03T00:00:01Z", "operatorNote": "hold"}}}}`)
	reg, err := validateRegistryBytes(validJSON)
	if err != nil || reg.Version != CurrentSchemaVersion || len(reg.Runs) != 1 {
		t.Fatalf("validateRegistryBytes(valid) = %+v, err=%v", reg, err)
	}

	if _, err := validateRegistryBytes([]byte(`{"version": 99, "runs": {}}`)); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("version 99 error = %v, want %v", err, ErrUnsupportedVersion)
	}

	corruptCases := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "trailing_json", raw: `{"version":1,"runs":{}}{}`},
		{name: "unknown_top_field", raw: `{"version":1,"runs":{},"extra":1}`},
		{name: "unknown_record_field", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z","extra":true}}}`},
		{name: "unknown_recovery_field", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z","recovery":{"reason":"x","recordedAt":"2026-12-03T00:00:00Z","extra":1}}}}`},
		{name: "key_mismatch", raw: `{"version":1,"runs":{"r1":{"runId":"r2","status":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
		{name: "invalid_status", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"BOGUS","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
		{name: "updated_before_created", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"CREATED","createdAt":"2026-12-03T00:00:05Z","updatedAt":"2026-12-03T00:00:01Z"}}}`},
		{name: "empty_recovery_reason", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:01Z","recovery":{"reason":" ","recordedAt":"2026-12-03T00:00:01Z"}}}}`},
		{name: "duplicate_version_keys", raw: `{"version":99,"version":1,"runs":{}}`},
		{name: "duplicate_version_same_value", raw: `{"version":1,"version":1,"runs":{}}`},
		{name: "duplicate_runs_keys", raw: `{"version":1,"runs":{},"runs":{"r1":{"runId":"r1","status":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
		{name: "duplicate_run_entry_in_runs", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"},"r1":{"runId":"r1","status":"CLEANED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:01Z"}}}`},
		{name: "duplicate_run_record_status_field", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","status":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
		{name: "case_colliding_status_and_STATUS", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","STATUS":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
		{name: "case_variant_Status_alone", raw: `{"version":1,"runs":{"r1":{"runId":"r1","Status":"CREATED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
		{name: "case_variant_top_level_Version", raw: `{"version":1,"Version":2,"runs":{}}`},
		{name: "case_variant_top_level_Runs", raw: `{"version":1,"runs":{},"Runs":{}}`},
		{name: "case_colliding_recovery_Reason", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:01Z","recovery":{"reason":"a","REASON":"b","recordedAt":"2026-12-03T00:00:01Z"}}}}`},
		{name: "case_variant_recovery_QuarantineDir", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:01Z","recovery":{"reason":"a","QuarantineDir":".quarantine/x","recordedAt":"2026-12-03T00:00:01Z"}}}}`},
		{name: "case_variant_recovery_RecordedAt", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:01Z","recovery":{"reason":"a","RecordedAt":"2026-12-03T00:00:01Z"}}}}`},
		{name: "case_variant_recovery_OperatorNote", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"QUARANTINED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:01Z","recovery":{"reason":"a","recordedAt":"2026-12-03T00:00:01Z","OperatorNote":"note"}}}}`},
		{name: "duplicate_nested_object_keys", raw: `{"version":1,"runs":{},"meta":{"nested":{"k":1,"k":2}}}`},
		{name: "unicode_escaped_duplicate_status", raw: `{"version":1,"runs":{"r1":{"runId":"r1","status":"CREATED","\u0073tatus":"CLEANED","createdAt":"2026-12-03T00:00:00Z","updatedAt":"2026-12-03T00:00:00Z"}}}`},
	}
	for _, tc := range corruptCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := validateRegistryBytes([]byte(tc.raw)); !errors.Is(err, ErrCorruptRegistry) {
				t.Fatalf("case %s error = %v, want %v", tc.name, err, ErrCorruptRegistry)
			}
		})
	}
}

func TestRegistryEvaluateAndClassifyTempSnapshot(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Second)
	t2 := t0.Add(20 * time.Second)

	marshal := func(reg RegistryFile) []byte {
		b, err := json.Marshal(reg)
		if err != nil {
			t.Fatalf("Marshal error: %v", err)
		}
		return b
	}

	// Exact T1/T2 counterexample: temp snapshot holds QUARANTINED with RecoveryInfo at T1,
	// while live registry advanced CREATED -> CLEANED at T2 > T1 without RecoveryInfo.
	// Lifecycle-DAG reachability and timestamps MUST NEVER cause deletion.
	liveCleaned := RegistryFile{
		Version: CurrentSchemaVersion,
		Runs: map[string]RunRecord{
			"run-t1t2": {
				RunID:     "run-t1t2",
				Status:    StatusCleaned,
				CreatedAt: t0,
				UpdatedAt: t2,
			},
		},
	}
	tmpQuarantinedT1 := RegistryFile{
		Version: CurrentSchemaVersion,
		Runs: map[string]RunRecord{
			"run-t1t2": {
				RunID:     "run-t1t2",
				Status:    StatusQuarantined,
				CreatedAt: t0,
				UpdatedAt: t1,
				Error:     "uncommitted failure",
				Recovery: &RecoveryInfo{
					Reason:        "checksum mismatch",
					QuarantineDir: ".quarantine/run-t1t2-001",
					RecordedAt:    t1,
					OperatorNote:  "keep evidence",
				},
			},
		},
	}
	fT1T2, canDelete := evaluateTempFileBytes(".registry-t1t2.tmp", marshal(tmpQuarantinedT1), true, nil, liveCleaned, true)
	if canDelete || fT1T2.Status != TempPreservedAmbiguous {
		t.Fatalf("T1 QUARANTINED vs T2 CLEANED must be preserved as ambiguous: canDelete=%v finding=%+v", canDelete, fT1T2)
	}

	// Comprehensive transition matrix: every differing state or metadata snapshot must be preserved
	// because schema v1 lacks causal commit provenance.
	differingCases := []struct {
		name string
		tmp  RegistryFile
		live RegistryFile
	}{
		{
			name: "CREATED_vs_STAGED",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusCreated, CreatedAt: t0, UpdatedAt: t0}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStaged, CreatedAt: t0, UpdatedAt: t1}}},
		},
		{
			name: "STAGED_vs_CONFIGURED",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStaged, CreatedAt: t0, UpdatedAt: t1}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusConfigured, CreatedAt: t0, UpdatedAt: t2}}},
		},
		{
			name: "CONFIGURED_vs_RUNNING",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusConfigured, CreatedAt: t0, UpdatedAt: t1}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusRunning, CreatedAt: t0, UpdatedAt: t2}}},
		},
		{
			name: "RUNNING_vs_STOPPED_bypass_branch",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusRunning, CreatedAt: t0, UpdatedAt: t1}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStopped, CreatedAt: t0, UpdatedAt: t2}}},
		},
		{
			name: "STOPPING_vs_STOPPED_bypass_branch",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStopping, CreatedAt: t0, UpdatedAt: t1}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStopped, CreatedAt: t0, UpdatedAt: t2}}},
		},
		{
			name: "FAILED_with_error_vs_CLEANED",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusFailed, CreatedAt: t0, UpdatedAt: t1, Error: "oom"}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusCleaned, CreatedAt: t0, UpdatedAt: t2}}},
		},
		{
			name: "FAILED_vs_QUARANTINED",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusFailed, CreatedAt: t0, UpdatedAt: t1, Error: "crash"}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusQuarantined, CreatedAt: t0, UpdatedAt: t2}}},
		},
		{
			name: "same_status_diff_error_older_ts",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStaged, CreatedAt: t0, UpdatedAt: t1, Error: "note-A"}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStaged, CreatedAt: t0, UpdatedAt: t2, Error: "note-B"}}},
		},
		{
			name: "equal_timestamp_diff_status",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusStaged, CreatedAt: t0, UpdatedAt: t1}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{"r": {RunID: "r", Status: StatusConfigured, CreatedAt: t0, UpdatedAt: t1}}},
		},
		{
			name: "subset_of_live_runs",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{"r1": {RunID: "r1", Status: StatusCreated, CreatedAt: t0, UpdatedAt: t0}}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{
				"r1": {RunID: "r1", Status: StatusCreated, CreatedAt: t0, UpdatedAt: t0},
				"r2": {RunID: "r2", Status: StatusCreated, CreatedAt: t0, UpdatedAt: t0},
			}},
		},
		{
			name: "empty_tmp_runs",
			tmp:  RegistryFile{Version: 1, Runs: map[string]RunRecord{}},
			live: RegistryFile{Version: 1, Runs: map[string]RunRecord{}},
		},
	}
	for _, tc := range differingCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			finding, canDel := evaluateTempFileBytes(fmt.Sprintf(".registry-%s.tmp", tc.name), marshal(tc.tmp), true, nil, tc.live, true)
			if canDel || finding.Status != TempPreservedAmbiguous {
				t.Fatalf("case %s expected preserved ambiguous, got canDelete=%v finding=%+v", tc.name, canDel, finding)
			}
		})
	}

	// Read error and incomplete/corrupt classifications + exact replica cleanup.
	exactDup, canDelExact := evaluateTempFileBytes(".registry-exact.tmp", marshal(tmpQuarantinedT1), true, nil, tmpQuarantinedT1, true)
	if !canDelExact || exactDup.Status != TempCleaned {
		t.Fatalf("exact replica expected %s/canDelete=true, got canDelete=%v finding=%+v", TempCleaned, canDelExact, exactDup)
	}
	if f, del := evaluateTempFileBytes(".registry-nolive.tmp", marshal(tmpQuarantinedT1), true, nil, RegistryFile{}, false); del || f.Status != TempPreservedAmbiguous {
		t.Fatalf("invalid live registry must preserve ambiguous temp, got del=%v f=%+v", del, f)
	}
	if f, del := evaluateTempFileBytes(".registry-empty.tmp", []byte("  "), true, nil, liveCleaned, true); del || f.Status != TempPreservedIncomplete {
		t.Fatalf("empty temp expected %s, got del=%v f=%+v", TempPreservedIncomplete, del, f)
	}
	if f, del := evaluateTempFileBytes(".registry-bad.tmp", []byte(`{"version":1`), true, nil, liveCleaned, true); del || f.Status != TempPreservedCorrupt {
		t.Fatalf("corrupt temp expected %s, got del=%v f=%+v", TempPreservedCorrupt, del, f)
	}
	if f, del := evaluateTempFileBytes(".registry-sym.tmp", nil, true, ErrSymlinkEscape, liveCleaned, true); del || f.Status != TempPreservedAmbiguous || !strings.Contains(f.Error, ErrSymlinkEscape.Error()) {
		t.Fatalf("symlink read error expected %s, got del=%v f=%+v", TempPreservedAmbiguous, del, f)
	}
	dupKeyTmp := fmt.Sprintf(`{"version":1,"runs":{"run-t1t2":{"runId":"run-t1t2","status":"CLEANED","STATUS":"CLEANED","createdAt":%q,"updatedAt":%q}}}`, t0.Format(time.RFC3339Nano), t2.Format(time.RFC3339Nano))
	if f, del := evaluateTempFileBytes(".registry-casedup.tmp", []byte(dupKeyTmp), true, nil, liveCleaned, true); del || f.Status != TempPreservedCorrupt {
		t.Fatalf("case-colliding duplicate temp expected %s/canDelete=false, got del=%v f=%+v", TempPreservedCorrupt, del, f)
	}
}
