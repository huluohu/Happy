package native

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
)

const forwardRecoveryHandoffFormat = "happy-forward-recovery-selection-handoff-v1"

type forwardRecoveryHandoff struct {
	Format   string              `json:"format"`
	History  Transaction         `json:"history"`
	Selected Transaction         `json:"selected"`
	Receipt  InstallationReceipt `json:"receipt"`
	Gate     Activation          `json:"gate"`
}

func forwardSelectionHandoffFile(c *ownedCustody, id string) string {
	return path.Join(c.paths.Control, "upgrade-recovery", id+".selection.json")
}

// Publish a deterministic, stopped replacement selection only after the data
// exchange and predecessor unit are already verified. The explicit recovery
// caller rechecks both application trees; this function does not start a
// service, select a different backup, or mutate either data tree.
func publishForwardRecoveryHandoff(ctx context.Context, c *ownedCustody, intent forwardCutoverIntent,
	handoff forwardRecoveryHandoff) (err error) {
	bad := errors.New("forward_recovery_selection_handoff_changed")
	if c == nil || handoff.Format != forwardRecoveryHandoffFormat || ctx.Err() != nil || intent.validate() != nil {
		return bad
	}
	checkStopped := func() (HostSnapshot, error) {
		if err := c.cold(); err != nil {
			return HostSnapshot{}, err
		}
		s, err := c.observe()
		if err != nil || validateOwnedUnit(s.Unit) != nil || validateStoppedObservation(s) != nil ||
			s.Unit.UnitFileState != "disabled" || s.BootID == "" || ctx.Err() != nil {
			return HostSnapshot{}, errors.Join(bad, err)
		}
		return s, nil
	}

	actual, err := checkStopped()
	if err != nil {
		return err
	}
	pendingView := handoff.History
	pendingView.Phase, pendingView.TerminalStatus = forwardRecoveryExchangePhase, ""
	// The named boot is used only to reproduce a pinned *selected* gate.
	// The live check above uses the actual current boot and disabled unit.
	bootForRecord := actual
	bootForRecord.BootID = handoff.Gate.BootID
	history, selected, activation, err := buildForwardRecoveryHandoff(
		c.ownership, pendingView, intent, handoff.Receipt, bootForRecord)
	if err != nil || handoff.Gate.BootID == "" ||
		!bytes.Equal(mustJSON(history), mustJSON(handoff.History)) ||
		!bytes.Equal(mustJSON(selected), mustJSON(handoff.Selected)) || activation != handoff.Gate {
		return errors.Join(bad, err)
	}

	recorded, err := c.ReadRecord(forwardCutoverIntentName(history.ID))
	if err != nil || !bytes.Equal(recorded, mustJSON(intent)) {
		return errors.Join(bad, err)
	}
	tree, err := c.InventoryData()
	active, analysisErr := c.fs.Stat(c.paths.Data)
	if err != nil || analysisErr != nil || tree.SHA256 != intent.PreparedInventorySHA256 ||
		!sameObject(active, intent.PreparedDataIdentity) {
		return errors.Join(bad, err, analysisErr)
	}
	old, err := c.VerifyRelease(history.OldRelease)
	if err != nil {
		return err
	}
	if err := verifyPendingForwardRelation(c, history, old); err != nil {
		return err
	}
	if err := verifySelectedUnit(c, old, c.owner, history.OldUnitSHA256); err != nil {
		return err
	}
	var receipt InstallationReceipt
	var gate Activation
	if readRecord(c, "receipt.json", &receipt) != nil || readRecord(c, "activation.json", &gate) != nil {
		return bad
	}
	previous := handoff.Receipt
	previous.Release, previous.UnitSHA256 = history.NewRelease, history.NewUnitSHA256
	if receipt != previous && receipt != handoff.Receipt {
		return bad
	}
	if gate == handoff.Gate {
		if receipt != handoff.Receipt {
			return bad
		}
	} else if err := verifyForwardExchangeBlocked(intent, c.ownership, pendingView, gate, actual); err != nil {
		return err
	}

	raw := mustJSON(handoff)
	target := forwardSelectionHandoffFile(c, history.ID)
	if got, e := readBounded(c.fs, target, transactionLimit); e == nil {
		if !bytes.Equal(got, raw) {
			return bad
		}
	} else if !errors.Is(e, fs.ErrNotExist) {
		return e
	} else if err := atomicBytes(c.fs, target, raw, 0600, false); err != nil {
		return err
	}
	if err := establishPrivateDurability(c.fs, target, raw); err != nil {
		return uncertainOutcome(err)
	}

	var pending Transaction
	pendingErr := readRecord(c, "transaction.json", &pending)
	if pendingErr != nil && !errors.Is(pendingErr, fs.ErrNotExist) {
		return pendingErr
	}
	var oldHistory Transaction
	archived := readRecord(c, path.Join("transactions", history.ID+".json"), &oldHistory)
	if archived == nil && !bytes.Equal(mustJSON(oldHistory), mustJSON(history)) {
		return bad
	}
	if archived != nil && !errors.Is(archived, fs.ErrNotExist) {
		return archived
	}
	// Until the old transaction is completely archived, preserve its
	// candidate-may-have-run marker and original selected identity.
	if pendingErr == nil && pending.ID == history.ID {
		if pending.TerminalStatus == "" {
			candidate := pending
			candidate.Phase, candidate.TerminalStatus = "completed", forwardRecoveryHandedOff
			candidate.DesiredBoot, candidate.DesiredRunning = false, false
			if pending.Phase != forwardRecoveryExchangePhase || !bytes.Equal(mustJSON(candidate), mustJSON(history)) {
				return bad
			}
			if err := writeRecord(c, "transaction.json", history); err != nil {
				return err
			}
		} else if !bytes.Equal(mustJSON(pending), mustJSON(history)) {
			return bad
		}
		// The active transaction recognizes both unit digests. The ordinary
		// manager otherwise relies on the install receipt alone, so install
		// the verified predecessor receipt before archiving that transaction.
		// The activation gate remains blocked until the replacement selection.
		if receipt != handoff.Receipt {
			if err := writeRecord(c, "receipt.json", handoff.Receipt); err != nil {
				return err
			}
			receipt = handoff.Receipt
		}
		if err := c.ArchiveTerminal(history); err != nil {
			return err
		}
		pendingErr = fs.ErrNotExist
	} else if archived != nil {
		return bad
	}
	var completed Transaction
	selectedHistory := readRecord(c, path.Join("transactions", selected.ID+".json"), &completed)
	if selectedHistory == nil {
		if !bytes.Equal(mustJSON(completed), mustJSON(selected)) || receipt != handoff.Receipt ||
			gate != handoff.Gate || (pendingErr == nil && !bytes.Equal(mustJSON(pending), mustJSON(selected))) {
			return bad
		}
		if pendingErr == nil {
			return c.ArchiveTerminal(selected)
		}
		return nil
	}
	if !errors.Is(selectedHistory, fs.ErrNotExist) {
		return selectedHistory
	}
	if pendingErr == nil && !bytes.Equal(mustJSON(pending), mustJSON(selected)) {
		return bad
	}
	if _, err := checkStopped(); err != nil {
		return err
	}
	if pendingErr != nil {
		if err := writeRecord(c, "transaction.json", selected); err != nil {
			return err
		}
	}
	if receipt != handoff.Receipt {
		return bad
	}
	if gate != handoff.Gate {
		if err := writeRecord(c, "activation.json", handoff.Gate); err != nil {
			return err
		}
	}
	if _, err := checkStopped(); err != nil {
		return err
	}
	return c.ArchiveTerminal(selected)
}
