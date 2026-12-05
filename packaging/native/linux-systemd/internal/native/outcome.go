package native

import (
	"errors"
	"fmt"
)

// ErrOutcomeUnknown is a machine-readable effect/durability classification.
// It adds no record field and must never be inferred from a human error string.
var ErrOutcomeUnknown = errors.New("native_outcome_unknown")

// ErrChangesApplied identifies an error after a confirmed filesystem change.
// ErrOutcomeUnknown takes precedence when both classifications are present.
var ErrChangesApplied = errors.New("native_changes_applied")

func changesApplied(err error) error {
	if err == nil || errors.Is(err, ErrChangesApplied) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrChangesApplied, err)
}

func uncertainOutcome(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrOutcomeUnknown) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
}
func classifyUnknownOutcome(out *Outcome, err error) {
	if errors.Is(err, ErrOutcomeUnknown) {
		out.Status = out.Operation + "_unknown"
		out.Code = "outcome_unknown"
	}
}

type commandExecutionError struct {
	Started bool
	Cause   error
}

func (e *commandExecutionError) Error() string {
	if e.Started {
		return "command_failed_after_start"
	}
	return "command_not_started"
}
func (e *commandExecutionError) Unwrap() error { return e.Cause }
func managerMutationError(err error) error {
	var execution *commandExecutionError
	if errors.As(err, &execution) && execution.Started {
		return uncertainOutcome(err)
	}
	return err
}
