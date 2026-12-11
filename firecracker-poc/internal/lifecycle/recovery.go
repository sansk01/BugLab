package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"buglab/firecracker-poc/internal/cleanup"
	"buglab/firecracker-poc/internal/registry"
)

// RecoveredRunAction describes how RecoverAbandoned classified an individual persisted run.
type RecoveredRunAction struct {
	RunID         string
	PriorStatus   registry.Status
	FinalStatus   registry.Status
	Action        string
	CleanupResult *cleanup.CleanupResult
	Error         string
}

// RecoverySummary captures the conservative recovery outcomes across the registry,
// temporary snapshots, quarantine directory, and unfinished runs.
type RecoverySummary struct {
	RegistryReport   registry.RecoveryReport
	QuarantineReport cleanup.ReconcileReport
	RunActions       []RecoveredRunAction
	AbandonedRuns    int
	CleanedRuns      int
	QuarantinedRuns  int
	PreservedRuns    int
	Errors           []string
}

// RecoverAbandoned performs conservative startup recovery from persisted state:
//  1. Reconciles .registry-*.tmp snapshots via Store.Recover without promoting incomplete
//     or ambiguous files.
//  2. Reconciles existing quarantine metadata via Cleaner.ReconcileQuarantine without
//     deleting ambiguous or quarantined data.
//  3. Identifies runs left in unfinished states (CREATED, STAGED, CONFIGURED, RUNNING,
//     STOPPING), terminates any active execution conservatively, transitions them to FAILED
//     (never to success), and optionally triggers idempotent cleanup once.
//  4. Leaves CLEANED, STOPPED, and QUARANTINED runs intact without duplicate cleanup.
func (m *Manager) RecoverAbandoned(ctx context.Context) (RecoverySummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var summary RecoverySummary
	if err := ctx.Err(); err != nil {
		summary.Errors = append(summary.Errors, err.Error())
		return summary, err
	}

	regReport, regErr := m.store.Recover()
	summary.RegistryReport = regReport
	if regErr != nil {
		summary.Errors = append(summary.Errors, "registry recovery: "+m.redactMessage(regErr.Error()))
		return summary, fmt.Errorf("registry recovery failed: %w", regErr)
	}

	qReport, qErr := m.cleaner.ReconcileQuarantine()
	summary.QuarantineReport = qReport
	if qErr != nil {
		summary.Errors = append(summary.Errors, "quarantine reconciliation: "+m.redactMessage(qErr.Error()))
		return summary, fmt.Errorf("quarantine reconciliation failed: %w", qErr)
	}

	records, listErr := m.store.List()
	if listErr != nil {
		summary.Errors = append(summary.Errors, "registry list: "+m.redactMessage(listErr.Error()))
		return summary, fmt.Errorf("list runs during recovery: %w", listErr)
	}

	var runErrs []error
	for _, rec := range records {
		if err := ctx.Err(); err != nil {
			runErrs = append(runErrs, err)
			summary.Errors = append(summary.Errors, err.Error())
			break
		}

		action, err := m.recoverSingleRun(ctx, rec)
		summary.RunActions = append(summary.RunActions, action)

		switch action.Action {
		case "CLEANED_ABANDONED":
			summary.AbandonedRuns++
			summary.CleanedRuns++
		case "QUARANTINED_ABANDONED":
			summary.AbandonedRuns++
			summary.QuarantinedRuns++
		case "MARKED_FAILED_PRESERVED":
			summary.AbandonedRuns++
			summary.PreservedRuns++
		case "PRESERVED_QUARANTINED", "PRESERVED_FAILED", "PRESERVED_STOPPED":
			summary.PreservedRuns++
		case "ALREADY_CLEANED":
			// Idempotent no-op.
		}

		if err != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("run %s: %s", rec.RunID, m.redactMessage(err.Error())))
			runErrs = append(runErrs, fmt.Errorf("recover run %s: %w", rec.RunID, err))
		}
	}

	return summary, errors.Join(runErrs...)
}

func (m *Manager) recoverSingleRun(ctx context.Context, rec registry.RunRecord) (RecoveredRunAction, error) {
	switch rec.Status {
	case registry.StatusCleaned:
		return RecoveredRunAction{
			RunID:       rec.RunID,
			PriorStatus: rec.Status,
			FinalStatus: rec.Status,
			Action:      "ALREADY_CLEANED",
		}, nil

	case registry.StatusQuarantined:
		return RecoveredRunAction{
			RunID:       rec.RunID,
			PriorStatus: rec.Status,
			FinalStatus: rec.Status,
			Action:      "PRESERVED_QUARANTINED",
		}, nil

	case registry.StatusStopped:
		// Already stopped cleanly or cancelled prior to restart; do not misclassify as abandoned
		// and do not silently run destructive cleanup unexpectedly unless requested explicitly.
		return RecoveredRunAction{
			RunID:       rec.RunID,
			PriorStatus: rec.Status,
			FinalStatus: rec.Status,
			Action:      "PRESERVED_STOPPED",
		}, nil

	case registry.StatusFailed:
		// Failed runs are preserved safely without re-cleaning by default on restart so
		// repeated recovery remains strictly idempotent and investigation context stays intact.
		return RecoveredRunAction{
			RunID:       rec.RunID,
			PriorStatus: rec.Status,
			FinalStatus: rec.Status,
			Action:      "PRESERVED_FAILED",
		}, nil
	}

	// Unfinished states: CREATED, STAGED, CONFIGURED, RUNNING, STOPPING.
	unlock := m.lockRun(rec.RunID)
	current, getErr := m.store.Get(rec.RunID)
	if getErr != nil {
		unlock()
		return RecoveredRunAction{
			RunID:       rec.RunID,
			PriorStatus: rec.Status,
			FinalStatus: rec.Status,
			Action:      "FAILED_LOOKUP",
			Error:       m.redactMessage(getErr.Error()),
		}, getErr
	}
	if current.Status == registry.StatusCleaned || current.Status == registry.StatusQuarantined ||
		current.Status == registry.StatusStopped || current.Status == registry.StatusFailed {
		unlock()
		return m.recoverSingleRun(ctx, current)
	}

	var stopErr error
	if current.Status == registry.StatusConfigured || current.Status == registry.StatusRunning || current.Status == registry.StatusStopping {
		unlock()
		forceCtx, cancel := contextWithClock(ctx, m.clock, m.gracePeriod)
		// Best-effort adapter force termination for abandoned runs left in active states.
		fErr := m.adapter.ForceTerminate(forceCtx, current.RunID)
		cancel()
		// Ignore adapter errors reporting a dead/never-started handle across process restarts,
		// while recording unexpected termination errors into recovery notes for operator visibility.
		if fErr != nil && !errors.Is(fErr, ErrExecutionNotSucceeded) {
			stopErr = fErr
		}
		unlock = m.lockRun(current.RunID)
	}

	now := m.clock.Now().UTC()
	reasonMsg := fmt.Sprintf("abandoned unfinished execution recovered from status %s", current.Status)
	if strings.TrimSpace(current.Error) != "" {
		reasonMsg = fmt.Sprintf("%s (prior error: %s)", reasonMsg, m.redactMessage(current.Error))
	}
	if stopErr != nil {
		reasonMsg = fmt.Sprintf("%s; adapter cleanup notice: %s", reasonMsg, m.redactMessage(stopErr.Error()))
	}

	updated, uErr := m.store.Update(current.RunID, registry.UpdateRequest{
		Status: registry.StatusFailed,
		Error:  &reasonMsg,
		Recovery: &registry.RecoveryInfo{
			Reason:       "abandoned_unfinished_run",
			RecordedAt:   now,
			OperatorNote: fmt.Sprintf("reconciled conservatively on restart from status %s", current.Status),
		},
	})
	if tracker := m.getTracker(); tracker != nil {
		tracker.UntrackRun(current.RunID)
	}
	unlock()

	if uErr != nil {
		return RecoveredRunAction{
			RunID:       current.RunID,
			PriorStatus: current.Status,
			FinalStatus: current.Status,
			Action:      "MARK_FAILED_ERROR",
			Error:       m.redactMessage(uErr.Error()),
		}, errors.Join(uErr, stopErr)
	}

	if !m.cleanRecoveredRuns {
		return RecoveredRunAction{
			RunID:       current.RunID,
			PriorStatus: current.Status,
			FinalStatus: updated.Status,
			Action:      "MARKED_FAILED_PRESERVED",
		}, stopErr
	}

	cleanSummary, cleanErr := m.InitiateCleanup(ctx, current.RunID)
	actionName := "MARKED_FAILED_PRESERVED"
	switch cleanSummary.Record.Status {
	case registry.StatusCleaned:
		actionName = "CLEANED_ABANDONED"
	case registry.StatusQuarantined:
		actionName = "QUARANTINED_ABANDONED"
	}
	combinedErr := errors.Join(stopErr, cleanErr)
	var errStr string
	if combinedErr != nil {
		errStr = m.redactMessage(combinedErr.Error())
	}
	resCopy := cleanSummary.Result
	return RecoveredRunAction{
		RunID:         current.RunID,
		PriorStatus:   current.Status,
		FinalStatus:   cleanSummary.Record.Status,
		Action:        actionName,
		CleanupResult: &resCopy,
		Error:         errStr,
	}, combinedErr
}
