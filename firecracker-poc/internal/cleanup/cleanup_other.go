//go:build !linux

package cleanup

func (c *Cleaner) pinBaseIdentityPlatform() error {
	return nil
}

func (c *Cleaner) cleanRunPlatform(string) (CleanupResult, error) {
	return CleanupResult{}, ErrUnsupportedPlatform
}

func (c *Cleaner) listQuarantinedPlatform() ([]QuarantineRecord, error) {
	return nil, ErrUnsupportedPlatform
}

func (c *Cleaner) reconcileQuarantinePlatform() (ReconcileReport, error) {
	return ReconcileReport{}, ErrUnsupportedPlatform
}

func (c *Cleaner) recordRecoveryDecisionPlatform(string, RecoveryDecision, string) (QuarantineRecord, error) {
	return QuarantineRecord{}, ErrUnsupportedPlatform
}
