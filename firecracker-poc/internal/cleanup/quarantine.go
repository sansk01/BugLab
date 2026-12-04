package cleanup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"buglab/firecracker-poc/internal/safety"
)

// RecoveryDecision represents an explicit operator decision on a quarantined run.
type RecoveryDecision string

const (
	DecisionHold                   RecoveryDecision = "HOLD"
	DecisionApprovedManualDisposal RecoveryDecision = "APPROVED_MANUAL_DISPOSAL"
	DecisionFalsePositive          RecoveryDecision = "FALSE_POSITIVE"
)

// QuarantineState represents the durability phase of a quarantine record.
type QuarantineState string

const (
	StatePending      QuarantineState = "QUARANTINE_PENDING"
	StateCommitted    QuarantineState = "QUARANTINED"
	StateOrphaned     QuarantineState = "QUARANTINE_ORPHANED"
	StateCorrupt      QuarantineState = "CORRUPT_METADATA"
	StateTempLeftover QuarantineState = "TEMP_METADATA_LEFTOVER"
)

var quarantineTimestampSuffix = regexp.MustCompile(`^(.*)-(\d{8}T\d{6}Z)-(\d{3,})$`)

// QuarantineRecord describes an ambiguous run entry preserved under .quarantine.
type QuarantineRecord struct {
	QuarantineID           string           `json:"quarantineId"`
	RunID                  string           `json:"runId"`
	State                  QuarantineState  `json:"state,omitempty"`
	Reason                 string           `json:"reason"`
	OriginalRelativePath   string           `json:"originalRelativePath"`
	QuarantinedRelativeDir string           `json:"quarantinedRelativeDir"`
	QuarantinedAt          time.Time        `json:"quarantinedAt"`
	SourceDev              uint64           `json:"sourceDev,omitempty"`
	SourceIno              uint64           `json:"sourceIno,omitempty"`
	ClaimNonce             string           `json:"claimNonce,omitempty"`
	RecoveryDecision       RecoveryDecision `json:"recoveryDecision,omitempty"`
	RecoveryNote           string           `json:"recoveryNote,omitempty"`
	ReviewedAt             *time.Time       `json:"reviewedAt,omitempty"`
	ConflictNote           string           `json:"conflictNote,omitempty"`
	TempArtifact           string           `json:"tempArtifact,omitempty"`
	CorruptMetadata        bool             `json:"corruptMetadata,omitempty"`
	CorruptError           string           `json:"corruptError,omitempty"`
}

// ReconcileReport summarizes quarantine inspection and metadata reconciliation.
type ReconcileReport struct {
	Valid                []QuarantineRecord
	Reconciled           []QuarantineRecord
	Incomplete           []QuarantineRecord
	Orphaned             []QuarantineRecord
	Corrupt              []QuarantineRecord
	TempLeftovers        []QuarantineRecord
	CleanedTempLeftovers []string
}

// IsValidRecoveryDecision reports whether decision is a supported operator decision.
func IsValidRecoveryDecision(decision RecoveryDecision) bool {
	switch decision {
	case DecisionHold, DecisionApprovedManualDisposal, DecisionFalsePositive:
		return true
	default:
		return false
	}
}

// IsValidQuarantineState reports whether state is a recognized quarantine state.
func IsValidQuarantineState(state QuarantineState) bool {
	switch state {
	case StatePending, StateCommitted, StateOrphaned, StateCorrupt, StateTempLeftover:
		return true
	default:
		return false
	}
}

// ListQuarantined discovers all quarantine records and orphaned entries from
// baseDir/.quarantine without automatically deleting any uncertain data.
// Corrupt metadata sidecars are reported with StateCorrupt and DecisionHold
// rather than hiding other valid entries.
func (c *Cleaner) ListQuarantined() ([]QuarantineRecord, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.listQuarantinedPlatform()
}

// ReconcileQuarantine inspects baseDir/.quarantine and reconciles incomplete
// pending records and orphan directories without deleting uncertain data:
//   - Crash after pending metadata write, before move: left incomplete with HOLD.
//   - Crash after move, before finalization: promoted to QUARANTINED with HOLD.
//   - Orphan entry with no metadata sidecar: sidecar created as QUARANTINE_ORPHANED with HOLD.
//   - Corrupt or symlinked metadata sidecar: preserved and surfaced in Corrupt with HOLD.
func (c *Cleaner) ReconcileQuarantine() (ReconcileReport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reconcileQuarantinePlatform()
}

// RecordRecoveryDecision explicitly records an operator review decision for a
// quarantined entry without automatically deleting the quarantined directory.
func (c *Cleaner) RecordRecoveryDecision(quarantineID string, decision RecoveryDecision, note string) (QuarantineRecord, error) {
	if !isSafeQuarantineID(quarantineID) {
		return QuarantineRecord{}, fmt.Errorf("%w: invalid quarantine ID %q", ErrInvalidRecoveryDecision, quarantineID)
	}
	if !IsValidRecoveryDecision(decision) {
		return QuarantineRecord{}, fmt.Errorf("%w: %q", ErrInvalidRecoveryDecision, decision)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recordRecoveryDecisionPlatform(quarantineID, decision, note)
}

func isSafeQuarantineID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	if strings.ContainsAny(id, `/\`) || strings.ContainsRune(id, 0) || strings.Contains(id, "..") {
		return false
	}
	return true
}

func isTempMetaName(name string) bool {
	return strings.HasPrefix(name, ".quarantine-meta-") && strings.HasSuffix(name, ".tmp")
}

func makeTempLeftoverRecord(tmpName string, decoded *QuarantineRecord, err error, observedAt time.Time) QuarantineRecord {
	if decoded != nil {
		rec := *decoded
		rec.State = StateTempLeftover
		rec.TempArtifact = tmpName
		rec.RecoveryDecision = DecisionHold
		rec.Reason = fmt.Sprintf("leftover temporary quarantine metadata %q (prior state %s)", tmpName, decoded.State)
		if rec.RecoveryNote == "" {
			rec.RecoveryNote = "unreconciled temporary quarantine metadata preserved for review"
		}
		if rec.QuarantinedAt.IsZero() {
			rec.QuarantinedAt = observedAt.UTC()
		}
		return rec
	}
	errMsg := "unreadable or invalid temporary metadata"
	if err != nil {
		errMsg = err.Error()
	}
	return QuarantineRecord{
		QuarantineID:     tmpName,
		State:            StateTempLeftover,
		Reason:           fmt.Sprintf("leftover temporary quarantine metadata %q", tmpName),
		QuarantinedAt:    observedAt.UTC(),
		RecoveryDecision: DecisionHold,
		RecoveryNote:     "incomplete or invalid temporary quarantine file preserved for review",
		TempArtifact:     tmpName,
		CorruptMetadata:  true,
		CorruptError:     errMsg,
	}
}

func inferRunIDFromQuarantineID(quarantineID string) string {
	if m := quarantineTimestampSuffix.FindStringSubmatch(quarantineID); len(m) == 4 {
		if safety.ValidateRunID(m[1]) == nil {
			return m[1]
		}
	}
	if safety.ValidateRunID(quarantineID) == nil {
		return quarantineID
	}
	return ""
}

// CanTransitionQuarantineState reports whether a quarantine record may
// validly transition from current to next state during finalization or reconciliation.
func CanTransitionQuarantineState(current, next QuarantineState) bool {
	switch current {
	case StatePending:
		return next == StatePending || next == StateCommitted
	case StateCommitted:
		return next == StateCommitted
	case StateOrphaned:
		return next == StateOrphaned
	default:
		return false
	}
}

// makeForeignCollisionOrphanRecord constructs an explicit orphan record for an
// external directory occupying a collided pending quarantine slot.
func makeForeignCollisionOrphanRecord(entryName string, observedAt time.Time, conflictNote string) QuarantineRecord {
	return QuarantineRecord{
		QuarantineID:           entryName,
		RunID:                  "",
		State:                  StateOrphaned,
		Reason:                 "foreign directory occupies collided pending quarantine slot; owner unknown",
		OriginalRelativePath:   "",
		QuarantinedRelativeDir: filepath.ToSlash(filepath.Join(QuarantineDirName, entryName)),
		QuarantinedAt:          observedAt.UTC(),
		RecoveryDecision:       DecisionHold,
		RecoveryNote:           "foreign entry preserved separately from pending collision record; inspect manually",
		ConflictNote:           conflictNote,
	}
}

func makeOrphanRecord(entryName string, observedAt time.Time) QuarantineRecord {
	runID := inferRunIDFromQuarantineID(entryName)
	return QuarantineRecord{
		QuarantineID:           entryName,
		RunID:                  runID,
		State:                  StateOrphaned,
		Reason:                 "orphan quarantine entry missing metadata sidecar",
		OriginalRelativePath:   runID,
		QuarantinedRelativeDir: filepath.ToSlash(filepath.Join(QuarantineDirName, entryName)),
		QuarantinedAt:          observedAt.UTC(),
		RecoveryDecision:       DecisionHold,
		RecoveryNote:           "metadata sidecar missing (possible crash during quarantine)",
	}
}

func makeCorruptRecord(metaName string, err error, observedAt time.Time) QuarantineRecord {
	qID := strings.TrimSuffix(metaName, ".json")
	return QuarantineRecord{
		QuarantineID:           qID,
		RunID:                  inferRunIDFromQuarantineID(qID),
		State:                  StateCorrupt,
		Reason:                 fmt.Sprintf("unreadable or corrupt quarantine metadata %q", metaName),
		QuarantinedRelativeDir: filepath.ToSlash(filepath.Join(QuarantineDirName, qID)),
		QuarantinedAt:          observedAt.UTC(),
		RecoveryDecision:       DecisionHold,
		CorruptMetadata:        true,
		CorruptError:           err.Error(),
	}
}

func marshalQuarantineRecord(rec QuarantineRecord) ([]byte, error) {
	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal quarantine metadata: %w", err)
	}
	return append(encoded, '\n'), nil
}

func decodeQuarantineRecord(data []byte) (QuarantineRecord, error) {
	var rec QuarantineRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return QuarantineRecord{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return QuarantineRecord{}, errors.New("unexpected trailing JSON data")
	}
	if rec.State == "" {
		rec.State = StateCommitted
	}
	if !IsValidQuarantineState(rec.State) {
		return QuarantineRecord{}, fmt.Errorf("invalid quarantine state %q", rec.State)
	}
	if !isSafeQuarantineID(rec.QuarantineID) || rec.Reason == "" || rec.QuarantinedAt.IsZero() {
		return QuarantineRecord{}, errors.New("missing required quarantine metadata fields")
	}
	if rec.RunID == "" && rec.State != StateOrphaned && rec.State != StateCorrupt && rec.State != StateTempLeftover {
		return QuarantineRecord{}, errors.New("missing runId in quarantine metadata")
	}
	return rec, nil
}

func sortQuarantineRecords(records []QuarantineRecord) {
	sort.Slice(records, func(i, j int) bool {
		if !records[i].QuarantinedAt.Equal(records[j].QuarantinedAt) {
			return records[i].QuarantinedAt.Before(records[j].QuarantinedAt)
		}
		return records[i].QuarantineID < records[j].QuarantineID
	})
}
