package native

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"reflect"
)

type managedForwardRecoveryBackend interface {
	prepareExplicitForwardRecovery(context.Context, *ownedCustody, Transaction) (forwardCutoverIntent, error)
	exchangeExplicitForwardRecovery(context.Context, *ownedCustody, Transaction, forwardCutoverIntent) error
	reopenManagedForwardRecovery(context.Context, Owner, string) (*ownedCustody, error)
	verifyRetainedForwardRecovery(context.Context, *ownedCustody, forwardCutoverIntent) error
}

// Recover only the requested pending managed forward upgrade. The failed
// application tree is retained and the recovered installation stays stopped;
// a fresh explicit start is the only operation that can make it executable.
func settleForwardRecovery(ctx context.Context, h ControllerHost, id string) (out Outcome, err error) {
	out = outcome("settle", "refused", "forward_recovery_preconditions_not_met")
	recovery, ok := h.(managedForwardRecoveryBackend)
	if !ok {
		return out, ErrUnavailable
	}
	before, owner, err := observeOwned(ctx, h)
	if err != nil {
		return out, err
	}
	if validateOwnedUnit(before.Unit) != nil || validateStoppedObservation(before) != nil || before.Unit.UnitFileState != "disabled" {
		return out, ErrUnavailable
	}
	opened, openErr := h.OpenOwned(ctx, ProductionPaths(), owner, ExistingInstall)
	c, ok := opened.(*ownedCustody)
	if openErr != nil {
		c, err = recovery.reopenManagedForwardRecovery(ctx, owner, id)
		if err != nil {
			return out, errors.Join(openErr, err)
		}
	} else if !ok {
		if opened != nil {
			_ = opened.Close()
		}
		return out, ErrUnavailable
	}
	defer closeOperation(c, &out, &err)
	if c.state == nil {
		if _, _, err := lockStopped(ctx, h, c); err != nil {
			return out, err
		}
	}

	var intent forwardCutoverIntent
	intentErr := readRecord(c, forwardCutoverIntentName(id), &intent)
	var handoff forwardRecoveryHandoff
	selectionRaw, selectionErr := readBounded(c.fs, forwardSelectionHandoffFile(c, id), transactionLimit)
	if selectionErr == nil {
		if intentErr != nil || decodeClosed(selectionRaw, transactionLimit, &handoff) != nil ||
			!bytes.Equal(selectionRaw, mustJSON(handoff)) || handoff.History.ID != id {
			return out, ErrUnavailable
		}
		if err := recovery.verifyRetainedForwardRecovery(ctx, c, intent); err != nil {
			return out, err
		}
		out.TransactionID = id
		if err := publishForwardRecoveryHandoff(ctx, c, intent, handoff); err != nil {
			return out, err
		}
		out.Status, out.Code = "restored_application_stopped", ""
		return out, nil
	} else if !errors.Is(selectionErr, fs.ErrNotExist) {
		return out, selectionErr
	}
	if intentErr != nil && !errors.Is(intentErr, fs.ErrNotExist) {
		return out, intentErr
	}
	tx, archived, err := readTransaction(c, id)
	if err != nil || archived || tx.TerminalStatus != "" || tx.Operation != "upgrade" ||
		!tx.CandidateMayHaveRun || tx.SelectedRelease != tx.NewRelease {
		return out, errors.Join(ErrUnavailable, err)
	}
	active, err := c.fs.Stat(c.paths.Data)
	if err != nil {
		return out, err
	}
	alreadyExchanged := intentErr == nil && sameObject(active, intent.PreparedDataIdentity)
	if !alreadyExchanged {
		if intentErr == nil && !sameObject(active, intent.FailedDataIdentity) {
			return out, ErrUnavailable
		}
		out.TransactionID = id
		intent, err = recovery.prepareExplicitForwardRecovery(ctx, c, tx)
		if err != nil {
			return out, err
		}
		tx, err = blockForwardRecoveryCandidate(ctx, c, tx, intent)
		if err != nil {
			return out, err
		}
		if err := recovery.exchangeExplicitForwardRecovery(ctx, c, tx, intent); err != nil {
			return out, err
		}
	}
	if err := recovery.verifyRetainedForwardRecovery(ctx, c, intent); err != nil {
		return out, err
	}
	out.TransactionID = id
	receipt, err := restoreVerifiedForwardUnit(ctx, h, c, tx, intent)
	if err != nil {
		return out, err
	}
	now, err := h.Observe(ctx)
	if err != nil {
		return out, err
	}
	history, selected, gate, err := buildForwardRecoveryHandoff(c.ownership, tx, intent, receipt, now)
	if err != nil {
		return out, err
	}
	handoff = forwardRecoveryHandoff{Format: forwardRecoveryHandoffFormat, History: history,
		Selected: selected, Receipt: receipt, Gate: gate}
	if err := publishForwardRecoveryHandoff(ctx, c, intent, handoff); err != nil {
		return out, err
	}
	out.Status, out.Code = "restored_application_stopped", ""
	return out, nil
}

func blockForwardRecoveryCandidate(ctx context.Context, c *ownedCustody, tx Transaction,
	intent forwardCutoverIntent) (Transaction, error) {
	var none Transaction
	if !reflect.DeepEqual(c.owner, tx.Owner) || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	if err := c.cold(); err != nil {
		return none, err
	}
	current, archived, err := readTransaction(c, tx.ID)
	if err != nil || archived || !reflect.DeepEqual(current, tx) {
		return none, ErrUnavailable
	}
	if err := intent.bind(c.ownership, tx, intent.Stage); err != nil {
		return none, err
	}
	var gate Activation
	if err := readRecord(c, "activation.json", &gate); err != nil || !matchingActivation(gate, tx, c.ownership.InstallID) {
		return none, ErrUnavailable
	}
	if !oneOf(gate.State, "blocked", "selected", "start-authorized", "ready") {
		return none, ErrUnavailable
	}
	snapshot, err := c.observe()
	if err != nil || snapshot.BootID == "" || validateStoppedObservation(snapshot) != nil ||
		validateOwnedUnit(snapshot.Unit) != nil || snapshot.Unit.UnitFileState != "disabled" {
		return none, ErrUnavailable
	}
	tx.Phase, tx.GateState = forwardRecoveryExchangePhase, "blocked"
	if err := writeRecord(c, "transaction.json", tx); err != nil {
		return none, err
	}
	if err := setGate(c, &tx, c.ownership.InstallID, snapshot.BootID, "blocked"); err != nil {
		return none, err
	}
	return tx, nil
}
