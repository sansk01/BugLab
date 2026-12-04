package retention

import (
	"errors"
	"fmt"
	"time"
)

const (
	// DefaultLogRetention is the proposed POC retention period for redacted diagnostic logs (7 days).
	DefaultLogRetention = 7 * 24 * time.Hour

	// DefaultMetadataRetention is the proposed POC retention period for run manifests and audit metadata (30 days).
	DefaultMetadataRetention = 30 * 24 * time.Hour
)

// ArtifactKind identifies a retained POC artifact category.
type ArtifactKind string

const (
	KindRedactedLog   ArtifactKind = "REDACTED_LOG"
	KindManifestAudit ArtifactKind = "MANIFEST_AUDIT"
)

var (
	// ErrInvalidTimestamp is returned when a zero creation timestamp is evaluated.
	ErrInvalidTimestamp = errors.New("artifact creation timestamp must not be zero")

	// ErrNegativeRetention is returned when a negative retention duration is configured.
	ErrNegativeRetention = errors.New("retention period must not be negative")

	// ErrNilClock is returned when a nil clock function is passed to a policy constructor.
	ErrNilClock = errors.New("clock function must not be nil")

	// ErrUnsupportedKind is returned when an unknown ArtifactKind is evaluated.
	ErrUnsupportedKind = errors.New("unsupported retention artifact kind")
)

// Decision holds the eligibility calculation for a single retained artifact.
// An artifact becomes eligible for expiry at and after the exact boundary
// CreatedAt + RetentionPeriod (i.e. !CheckedAt.Before(ExpiresAt)).
type Decision struct {
	Kind            ArtifactKind
	CreatedAt       time.Time
	CheckedAt       time.Time
	ExpiresAt       time.Time
	RetentionPeriod time.Duration
	Age             time.Duration
	Remaining       time.Duration
	Expired         bool
}

// RunEligibility summarizes separate log and manifest/audit eligibility for a run.
type RunEligibility struct {
	RedactedLogs  Decision
	ManifestAudit Decision
}

// Policy evaluates retention eligibility using an injected clock without
// modifying or deleting any files.
type Policy struct {
	now               func() time.Time
	logRetention      time.Duration
	metadataRetention time.Duration
}

// NewPolicy creates a retention Policy using the proposed POC periods
// (7 days for redacted logs and 30 days for run manifests and audit metadata).
func NewPolicy(now func() time.Time) (*Policy, error) {
	return NewCustomPolicy(now, DefaultLogRetention, DefaultMetadataRetention)
}

// NewCustomPolicy creates a retention Policy with explicit durations and clock.
func NewCustomPolicy(now func() time.Time, logRetention, metadataRetention time.Duration) (*Policy, error) {
	if now == nil {
		return nil, ErrNilClock
	}
	if logRetention < 0 || metadataRetention < 0 {
		return nil, ErrNegativeRetention
	}
	return &Policy{
		now:               now,
		logRetention:      logRetention,
		metadataRetention: metadataRetention,
	}, nil
}

// CheckLog calculates retention eligibility for redacted diagnostic logs (7 days).
func (p *Policy) CheckLog(createdAt time.Time) (Decision, error) {
	return p.Check(KindRedactedLog, createdAt)
}

// CheckMetadata calculates retention eligibility for run manifests and audit metadata (30 days).
func (p *Policy) CheckMetadata(createdAt time.Time) (Decision, error) {
	return p.Check(KindManifestAudit, createdAt)
}

// Check evaluates whether an artifact of kind created at createdAt has reached
// its retention expiry boundary according to the injected clock.
func (p *Policy) Check(kind ArtifactKind, createdAt time.Time) (Decision, error) {
	if p == nil || p.now == nil {
		return Decision{}, ErrNilClock
	}
	if createdAt.IsZero() {
		return Decision{}, ErrInvalidTimestamp
	}

	var period time.Duration
	switch kind {
	case KindRedactedLog:
		period = p.logRetention
	case KindManifestAudit:
		period = p.metadataRetention
	default:
		return Decision{}, fmt.Errorf("%w: %q", ErrUnsupportedKind, kind)
	}

	createdUTC := createdAt.UTC()
	checkedUTC := p.now().UTC()
	expiresAt := createdUTC.Add(period)
	age := checkedUTC.Sub(createdUTC)

	expired := !checkedUTC.Before(expiresAt)
	remaining := time.Duration(0)
	if !expired {
		remaining = expiresAt.Sub(checkedUTC)
	}

	return Decision{
		Kind:            kind,
		CreatedAt:       createdUTC,
		CheckedAt:       checkedUTC,
		ExpiresAt:       expiresAt,
		RetentionPeriod: period,
		Age:             age,
		Remaining:       remaining,
		Expired:         expired,
	}, nil
}

// EvaluateRun evaluates both redacted-log (7d) and manifest/audit (30d)
// retention eligibility independently for a single run.
func (p *Policy) EvaluateRun(logsCreatedAt, metadataCreatedAt time.Time) (RunEligibility, error) {
	logsDecision, err := p.CheckLog(logsCreatedAt)
	if err != nil {
		return RunEligibility{}, fmt.Errorf("evaluate log retention: %w", err)
	}
	metaDecision, err := p.CheckMetadata(metadataCreatedAt)
	if err != nil {
		return RunEligibility{}, fmt.Errorf("evaluate metadata retention: %w", err)
	}
	return RunEligibility{
		RedactedLogs:  logsDecision,
		ManifestAudit: metaDecision,
	}, nil
}
