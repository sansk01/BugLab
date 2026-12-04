package retention

import (
	"errors"
	"testing"
	"time"
)

func TestRetentionPolicyValidation(t *testing.T) {
	t.Parallel()

	if _, err := NewPolicy(nil); !errors.Is(err, ErrNilClock) {
		t.Fatalf("NewPolicy(nil) error = %v, want %v", err, ErrNilClock)
	}
	if _, err := NewCustomPolicy(time.Now, -time.Hour, DefaultMetadataRetention); !errors.Is(err, ErrNegativeRetention) {
		t.Fatalf("negative log retention error = %v, want %v", err, ErrNegativeRetention)
	}
	if _, err := NewCustomPolicy(time.Now, DefaultLogRetention, -time.Minute); !errors.Is(err, ErrNegativeRetention) {
		t.Fatalf("negative metadata retention error = %v, want %v", err, ErrNegativeRetention)
	}

	p, err := NewPolicy(func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}
	if _, err := p.CheckLog(time.Time{}); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("zero timestamp error = %v, want %v", err, ErrInvalidTimestamp)
	}
	if _, err := p.Check(ArtifactKind("UNKNOWN"), time.Now()); !errors.Is(err, ErrUnsupportedKind) {
		t.Fatalf("unknown kind error = %v, want %v", err, ErrUnsupportedKind)
	}
}

func TestRetentionBoundariesWithInjectedClock(t *testing.T) {
	t.Parallel()

	created := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	now := created

	policy, err := NewPolicy(func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	tests := []struct {
		name        string
		kind        ArtifactKind
		checkAt     time.Time
		wantExpired bool
		wantRemain  time.Duration
	}{
		{
			name:        "log before expiry (1 second prior to 7d)",
			kind:        KindRedactedLog,
			checkAt:     created.Add(7*24*time.Hour - time.Second),
			wantExpired: false,
			wantRemain:  time.Second,
		},
		{
			name:        "log exactly at 7d boundary",
			kind:        KindRedactedLog,
			checkAt:     created.Add(7 * 24 * time.Hour),
			wantExpired: true,
			wantRemain:  0,
		},
		{
			name:        "log after 7d expiry",
			kind:        KindRedactedLog,
			checkAt:     created.Add(7*24*time.Hour + time.Minute),
			wantExpired: true,
			wantRemain:  0,
		},
		{
			name:        "metadata before expiry at 7d (logs expired, metadata active)",
			kind:        KindManifestAudit,
			checkAt:     created.Add(7 * 24 * time.Hour),
			wantExpired: false,
			wantRemain:  23 * 24 * time.Hour,
		},
		{
			name:        "metadata 1 nanosecond before 30d boundary",
			kind:        KindManifestAudit,
			checkAt:     created.Add(30*24*time.Hour - time.Nanosecond),
			wantExpired: false,
			wantRemain:  time.Nanosecond,
		},
		{
			name:        "metadata exactly at 30d boundary",
			kind:        KindManifestAudit,
			checkAt:     created.Add(30 * 24 * time.Hour),
			wantExpired: true,
			wantRemain:  0,
		},
		{
			name:        "metadata after 30d expiry",
			kind:        KindManifestAudit,
			checkAt:     created.Add(31 * 24 * time.Hour),
			wantExpired: true,
			wantRemain:  0,
		},
		{
			name:        "future creation timestamp due to clock skew never expires",
			kind:        KindRedactedLog,
			checkAt:     created.Add(-time.Minute),
			wantExpired: false,
			wantRemain:  7*24*time.Hour + time.Minute,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now = tc.checkAt
			dec, err := policy.Check(tc.kind, created)
			if err != nil {
				t.Fatalf("Check(%s) error: %v", tc.kind, err)
			}
			if dec.Expired != tc.wantExpired {
				t.Fatalf("Expired = %v, want %v (checked=%v expires=%v)", dec.Expired, tc.wantExpired, dec.CheckedAt, dec.ExpiresAt)
			}
			if dec.Remaining != tc.wantRemain {
				t.Fatalf("Remaining = %v, want %v", dec.Remaining, tc.wantRemain)
			}
		})
	}
}

func TestEvaluateRunSeparateLogAndMetadataPeriods(t *testing.T) {
	t.Parallel()

	runStart := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	now := runStart.Add(10 * 24 * time.Hour)

	policy, err := NewPolicy(func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewPolicy error: %v", err)
	}

	eligibility, err := policy.EvaluateRun(runStart, runStart)
	if err != nil {
		t.Fatalf("EvaluateRun error: %v", err)
	}

	if !eligibility.RedactedLogs.Expired {
		t.Fatal("expected 10-day-old redacted logs to exceed 7-day retention")
	}
	if eligibility.ManifestAudit.Expired {
		t.Fatal("expected 10-day-old manifest/audit metadata to remain within 30-day retention")
	}
	if eligibility.RedactedLogs.RetentionPeriod != 7*24*time.Hour {
		t.Fatalf("log retention = %v, want 7d", eligibility.RedactedLogs.RetentionPeriod)
	}
	if eligibility.ManifestAudit.RetentionPeriod != 30*24*time.Hour {
		t.Fatalf("metadata retention = %v, want 30d", eligibility.ManifestAudit.RetentionPeriod)
	}

	// Advance injected clock past 30 days.
	now = runStart.Add(30 * 24 * time.Hour)
	eligibility, err = policy.EvaluateRun(runStart, runStart)
	if err != nil {
		t.Fatalf("EvaluateRun after advance error: %v", err)
	}
	if !eligibility.RedactedLogs.Expired || !eligibility.ManifestAudit.Expired {
		t.Fatalf("expected both artifacts expired at 30 days: %+v", eligibility)
	}
}
