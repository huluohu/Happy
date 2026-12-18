package native

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path"
	"reflect"
	"strconv"
)

const baiduSwitchOperation = "baidu-unit-switch"

type baiduUnitSwitchCalls struct {
	mark                             func(string) error
	publish, reload, observe, finish func(bool) error
}

// A retry never reuses a reload authorization. Observing an issued result
// is distinct from choosing an explicit rollback to the original projection.
func baiduDriveUnitSwitch(verb, phase string, do baiduUnitSwitchCalls) error {
	finish := func(managed bool) error {
		if e := do.observe(managed); e != nil {
			return e
		}
		return do.finish(managed)
	}
	if verb == "check" {
		switch phase {
		case "select_reload_issued":
			return finish(true)
		case "rollback_reload_issued", "rollback_write_intent":
			return finish(false)
		default:
			return errBaiduSelectedStartRefused
		}
	}
	prefix := "select"
	managed := true
	switch {
	case verb == "select" && phase == "switch_prepared":
	case verb == "rollback" && oneOf(phase, "switch_prepared", "select_write_intent", "select_reload_issued", "rollback_write_intent"):
		prefix, managed = "rollback", false
	default:
		return errBaiduSelectedStartRefused
	}
	if e := do.mark(prefix + "_write_intent"); e != nil {
		return e
	}
	if e := do.publish(managed); e != nil {
		return e
	}
	if e := do.mark(prefix + "_reload_issued"); e != nil {
		return e
	}
	if e := do.reload(managed); e != nil {
		return e
	}
	return finish(managed)
}

type baiduSwitchAnchor struct {
	Format         string              `json:"format"`
	TxID           string              `json:"txId"`
	BootID         string              `json:"bootId"`
	Original       InstallationReceipt `json:"original"`
	Source         InstallationReceipt `json:"source"`
	ToManaged      bool                `json:"toManaged"`
	OriginalGate   Activation          `json:"originalGate"`
	ManagedUnitSHA string              `json:"managedUnitSha256"`
	PolicySHA      string              `json:"policySha256"`
	ManagerSHA     string              `json:"managerSha256"`
}

func baiduAnchorName(c *ownedCustody, id string) (string, error) {
	if c == nil || c.paths != ProductionPaths() || c.guard() != nil || !validID(id) {
		return "", errBaiduSelectedStartRefused
	}
	return path.Join(c.paths.Control, "baidu-unit-switch-"+id+"-v1.json"), nil
}

func validateBaiduSwitchTransaction(tx Transaction, x baiduSwitchAnchor, r Release, ordinary, managed []byte) bool {
	return x.Format == "happy-baidu-unit-switch-v1" && validID(x.TxID) && validID(x.Original.InstallID) &&
		x.BootID != "" && x.Original.Owner == tx.Owner && !x.Original.RetainedData &&
		x.Source.Owner == tx.Owner && !x.Source.RetainedData && x.Source.InstallID == x.Original.InstallID &&
		x.Source.Release == x.Original.Release &&
		(x.ToManaged && x.Source.UnitSHA256 == x.Original.UnitSHA256 && baiduManagedDigestValid(x.PolicySHA) && baiduManagedDigestValid(x.ManagerSHA) ||
			!x.ToManaged && x.Source.UnitSHA256 == x.ManagedUnitSHA && x.PolicySHA == "" && x.ManagerSHA == "") &&
		x.Original.Release == releaseIdentity(r) && x.Original.UnitSHA256 == digest(ordinary) &&
		x.OriginalGate.InstallID == x.Original.InstallID && x.OriginalGate.UnitSHA256 == x.Source.UnitSHA256 &&
		x.OriginalGate.UID == tx.Owner.UID && x.OriginalGate.GID == tx.Owner.GID &&
		x.ManagedUnitSHA == digest(managed) && x.ManagedUnitSHA != x.Original.UnitSHA256 &&
		tx.ID == x.TxID && tx.Operation == baiduSwitchOperation && !tx.CandidateMayHaveRun && !tx.DesiredBoot && !tx.DesiredRunning &&
		len(tx.Attempts) == 0 && tx.OldRelease == (ReleaseIdentity{}) && tx.SelectedRelease == tx.NewRelease &&
		tx.NewRelease == x.Original.Release && tx.OldUnitSHA256 == x.Original.UnitSHA256 &&
		oneOf(tx.NewUnitSHA256, x.Original.UnitSHA256, x.ManagedUnitSHA) &&
		oneOf(tx.GateState, "blocked", "selected")
}

func baiduSwitchStopSnapshot(s HostSnapshot, x baiduSwitchAnchor) bool {
	return s.BootID == x.BootID && validateAccount(x.Original.Owner, s.Account) == nil &&
		validateStoppedObservation(s) == nil && (s.Unit.UnitFileState == "disabled" && validateOwnedUnit(s.Unit) == nil ||
		validateBaiduSelectedUnit(s.Unit) == nil)
}

// SelectBaiduManaged never starts the service or loads credential bytes.
// It switches only a stopped, pinned, already installed HTTPS release.
func SelectBaiduManaged(ctx context.Context, host ControllerHost) (Outcome, error) {
	return switchInstalledBaiduUnit(ctx, host, true)
}
func DisableBaiduManaged(ctx context.Context, host ControllerHost) (Outcome, error) {
	return switchInstalledBaiduUnit(ctx, host, false)
}

func switchInstalledBaiduUnit(ctx context.Context, host ControllerHost, toManaged bool) (out Outcome, err error) {
	operation, verb := "select-baidu-readonly", "select"
	accept, read := validateOwnedUnit, verifySelectedUnit
	if !toManaged {
		operation, verb = "disable-baidu-readonly", "rollback"
		accept, read = validateBaiduSelectedUnit, verifyBaiduSelectedInstalledUnit
	}
	out = outcome(operation, "refused", "")
	defer func() { markPartial(&out, &err) }()
	h, ok := host.(*linuxHost)
	if !ok || os.Geteuid() != 0 {
		return out, errBaiduSelectedStartRefused
	}
	any, s, receipt, a, r, e := openEstablishedWith(ctx, h, accept, read)
	if e != nil {
		return out, e
	}
	defer closeOperation(any, &out, &err)
	c, ok := any.(*ownedCustody)
	if !ok || (toManaged && s.Unit.UnitFileState != "disabled") || validateStoppedObservation(s) != nil {
		return out, errBaiduSelectedStartRefused
	}
	lease, s, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	ordinary, e := RenderUnit(r, receipt.Owner)
	if e != nil {
		return out, e
	}
	managed, e := renderBaiduManagedOptInUnit(r, receipt.Owner)
	if e != nil {
		return out, e
	}
	stock := receipt
	stock.UnitSHA256 = digest(ordinary)
	policySHA, managerSHA := "", ""
	if toManaged {
		review, e := c.readBaiduInstalledOptIn(r, receipt)
		if e != nil || !bytes.Equal(review.unit, managed) || stock.UnitSHA256 != a.UnitSHA256 {
			return out, errBaiduSelectedStartRefused
		}
		if e = checkBaiduSelectionManager(ctx, review.approval.ManagerSHA, s.BootID); e != nil {
			return out, e
		}
		if e = c.checkBaiduSelectionMaterials(review); e != nil {
			return out, e
		}
		policySHA, managerSHA = review.policySHA, review.approval.ManagerSHA
	}
	id, e := randomID()
	if e != nil {
		return out, e
	}
	x := baiduSwitchAnchor{Format: "happy-baidu-unit-switch-v1", TxID: id, BootID: s.BootID, Original: stock, Source: receipt, ToManaged: toManaged,
		OriginalGate: a, ManagedUnitSHA: digest(managed), PolicySHA: policySHA, ManagerSHA: managerSHA}
	tx := Transaction{Format: "happy-transaction-v1", ID: id, Operation: baiduSwitchOperation, Phase: "switch_prepared",
		OldUnitSHA256: stock.UnitSHA256, NewUnitSHA256: x.ManagedUnitSHA, Owner: receipt.Owner,
		SelectedRelease: receipt.Release, NewRelease: receipt.Release, GateState: "blocked", Attempts: []Attempt{}}
	if !baiduSwitchStopSnapshot(s, x) || !validateBaiduSwitchTransaction(tx, x, r, ordinary, managed) || c.cold() != nil {
		return out, errBaiduSelectedStartRefused
	}
	name, e := baiduAnchorName(c, id)
	if e != nil {
		return out, e
	}
	if e = atomicBytes(c.fs, name, mustJSON(x), 0600, false); e != nil {
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out.TransactionID = id
	out.Status = "transaction_pending"
	e = h.applyBaiduProjection(ctx, c, &tx, x, r, ordinary, managed, verb)
	if e != nil {
		return out, e
	}
	out.Status = "selected_stopped"
	if !toManaged {
		out.Status = "original_stopped"
	}
	return out, nil
}

func (c *ownedCustody) readBaiduSelectionMaterials() ([]byte, []byte, error) {
	read := func(name string, limit int64) ([]byte, error) {
		f, old, e := c.fs.Open(name)
		if e != nil {
			return nil, errBaiduSelectedStartRefused
		}
		defer f.Close()
		if old.Kind != "file" || old.UID != 0 || old.GID != 0 || old.Mode != 0600 || old.Links != 1 || old.Size <= 0 || old.Size > limit {
			return nil, errBaiduSelectedStartRefused
		}
		b, e := io.ReadAll(io.LimitReader(f, limit+1))
		now, ne := c.fs.Stat(name)
		if e != nil || ne != nil || now != old || int64(len(b)) != old.Size {
			clear(b)
			return nil, errBaiduSelectedStartRefused
		}
		return b, nil
	}
	cfg, e := read("/etc/happy/credentials/baidu/profile.json", 8192)
	if e != nil {
		return nil, nil, e
	}
	key, e := read("/etc/happy/credentials/baidu/app-key", 4096)
	if e != nil {
		clear(cfg)
		return nil, nil, e
	}
	return cfg, key, nil
}

func (c *ownedCustody) checkBaiduSelectionMaterials(review baiduManagedReviewedUnit) error {
	cfg, key, err := c.readBaiduSelectionMaterials()
	if err != nil {
		return err
	}
	defer clear(cfg)
	defer clear(key)
	_, err = validateBaiduManagedInputs(review, cfg, key)
	return err
}

func (c *ownedCustody) checkBaiduSwitchGate(tx Transaction, x baiduSwitchAnchor) bool {
	var a Activation
	var receipt InstallationReceipt
	if c.ownership.InstallID != x.Original.InstallID || c.owner != x.Original.Owner ||
		readRecord(c, "activation.json", &a) != nil || readRecord(c, "receipt.json", &receipt) != nil {
		return false
	}
	newReceipt := x.Original
	newReceipt.UnitSHA256 = x.ManagedUnitSHA
	if receipt != x.Original && receipt != newReceipt {
		return false
	}
	// The original receipt/gate are allowed only before this transition
	// writes a blocked gate. Later all intermediate gates identify this tx.
	if oneOf(tx.Phase, "switch_prepared", "select_write_intent", "rollback_write_intent") && a == x.OriginalGate && receipt == x.Source {
		raw, e := c.ReadUnit()
		return e == nil && digest(raw) == x.Source.UnitSHA256
	}
	for _, sum := range []string{x.Original.UnitSHA256, x.ManagedUnitSHA} {
		expected := tx
		expected.NewUnitSHA256 = sum
		if a == activationFor(expected, x.Original.InstallID, x.BootID, "blocked") ||
			a == activationFor(expected, x.Original.InstallID, x.BootID, "selected") {
			return true
		}
	}
	return false
}

func (h *linuxHost) applyBaiduProjection(ctx context.Context, c *ownedCustody, tx *Transaction, x baiduSwitchAnchor, r Release, ordinary, managed []byte, verb string) error {
	if !validateBaiduSwitchTransaction(*tx, x, r, ordinary, managed) || !c.checkBaiduSwitchGate(*tx, x) || c.cold() != nil || ctx.Err() != nil ||
		!x.ToManaged && verb == "select" {
		return errBaiduSelectedStartRefused
	}
	verify := func(wantManaged bool) (Activation, []byte, error) {
		a := activationFor(*tx, x.Original.InstallID, x.BootID, "blocked")
		raw, err := c.ReadUnit()
		if err != nil || !bytes.Equal(raw, ordinary) && !bytes.Equal(raw, managed) {
			return a, nil, errBaiduSelectedStartRefused
		}
		current, e := h.Observe(ctx)
		if e != nil || !baiduSwitchStopSnapshot(current, x) || !c.checkBaiduSwitchGate(*tx, x) || c.cold() != nil {
			return a, nil, errBaiduSelectedStartRefused
		}
		target := ordinary
		if wantManaged {
			if !x.ToManaged {
				return a, nil, errBaiduSelectedStartRefused
			}
			review, e := c.readBaiduInstalledOptIn(r, x.Original)
			if e != nil || review.policySHA != x.PolicySHA || review.approval.ManagerSHA != x.ManagerSHA || !bytes.Equal(review.unit, managed) {
				return a, nil, errBaiduSelectedStartRefused
			}
			target = managed
		}
		return a, target, nil
	}
	checkProjection := func(wantManaged bool) error {
		a, target, e := verify(wantManaged)
		if e != nil {
			return e
		}
		raw, e := c.ReadUnit()
		if e != nil || !bytes.Equal(raw, target) {
			return errBaiduSelectedStartRefused
		}
		first, e := h.Observe(ctx)
		if e != nil || !baiduSwitchStopSnapshot(first, x) || h.verifyUnitFiles(first.Unit) != nil {
			return errBaiduSelectedStartRefused
		}
		if wantManaged {
			p := baiduRootStartupApproval{BootID: x.BootID, ManagerSHA: x.ManagerSHA}
			if h.verifyBaiduSelectedLoadedDefinition(ctx, r, tx.Owner, a, first, p) != nil {
				return errBaiduSelectedStartRefused
			}
		} else if first.Unit.UnitFileState != "disabled" || h.verifyLoadedDefinition(ctx, r, tx.Owner) != nil {
			return errBaiduSelectedStartRefused
		}
		after, e := h.Observe(ctx)
		if e != nil || !reflect.DeepEqual(first, after) || c.cold() != nil {
			return errBaiduSelectedStartRefused
		}
		return nil
	}
	mark := func(phase string) error {
		*tx = baiduUnitSwitchMarked(*tx, phase)
		if e := writeRecord(c, "transaction.json", *tx); e != nil {
			return e
		}
		return setGate(c, tx, x.Original.InstallID, x.BootID, "blocked")
	}
	publish := func(wantManaged bool) error {
		_, raw, e := verify(wantManaged)
		if e != nil {
			return e
		}
		curr, e := c.ReadUnit()
		if e != nil {
			return e
		}
		if bytes.Equal(curr, raw) {
			return nil
		}
		if wantManaged && checkBaiduSelectionManager(ctx, x.ManagerSHA, x.BootID) != nil {
			return errBaiduManager257Required
		}
		return atomicBytes(c.fs, c.paths.Unit, raw, 0644, true)
	}
	reload := func(wantManaged bool) error {
		_, target, e := verify(wantManaged)
		if e != nil {
			return e
		}
		current, e := c.ReadUnit()
		if e != nil || !bytes.Equal(current, target) {
			return errBaiduSelectedStartRefused
		}
		if e = establishPrivateDurability(c.fs, path.Join(c.paths.Control, "transaction.json"), mustJSON(*tx)); e != nil {
			return e
		}
		if _, e = h.systemctl(ctx, "daemon-reload"); e != nil {
			return managerMutationError(e)
		}
		return nil
	}
	finish := func(wantManaged bool) error {
		if e := checkProjection(wantManaged); e != nil {
			return e
		}
		raw, e := c.ReadUnit()
		if e != nil {
			return e
		}
		receipt, e := baiduProvedProjectionReceipt(x, wantManaged, digest(raw))
		if e != nil {
			return e
		}
		if tx.NewUnitSHA256 != receipt.UnitSHA256 {
			// Keep both unit hashes admissible while the old static file is
			// still present. Normalize only after exact stock file + loaded
			// definition + stopped state have all been observed.
			tx.NewUnitSHA256 = receipt.UnitSHA256
			if e = writeRecord(c, "transaction.json", *tx); e != nil {
				return e
			}
		}
		if e = writeRecord(c, "receipt.json", receipt); e != nil {
			return e
		}
		if e := setGate(c, tx, receipt.InstallID, x.BootID, "selected"); e != nil {
			return e
		}
		return finishTransaction(c, tx, "installed_stopped")
	}
	if tx.Phase == "completed" && verb == "check" {
		if tx.TerminalStatus != "installed_stopped" || tx.GateState != "selected" {
			return errBaiduSelectedStartRefused
		}
		wantManaged := tx.NewUnitSHA256 == x.ManagedUnitSHA
		if e := checkProjection(wantManaged); e != nil {
			return e
		}
		var receipt InstallationReceipt
		var gate Activation
		if readRecord(c, "receipt.json", &receipt) != nil || readRecord(c, "activation.json", &gate) != nil ||
			receipt.UnitSHA256 != tx.NewUnitSHA256 || gate != activationFor(*tx, x.Original.InstallID, x.BootID, "selected") {
			return errBaiduSelectedStartRefused
		}
		return c.ArchiveTerminal(*tx)
	}
	return baiduDriveUnitSwitch(verb, tx.Phase, baiduUnitSwitchCalls{mark, publish, reload, checkProjection, finish})
}

// A durable phase marker changes no hash until exact loaded readback.
func baiduUnitSwitchMarked(tx Transaction, phase string) Transaction {
	tx.Phase = phase
	return tx
}

func baiduProvedProjectionReceipt(x baiduSwitchAnchor, managed bool, observed string) (InstallationReceipt, error) {
	receipt := x.Original
	if managed {
		receipt.UnitSHA256 = x.ManagedUnitSHA
	}
	if receipt.UnitSHA256 != observed {
		return InstallationReceipt{}, errBaiduSelectedStartRefused
	}
	return receipt, nil
}

func ReadBackBaiduManaged(ctx context.Context, host ControllerHost, id, verb string) (out Outcome, err error) {
	out = outcome("reconcile-baidu-readonly", "refused", "managed_outcome_unknown")
	defer func() { classifyUnknownOutcome(&out, err) }()
	h, ok := host.(*linuxHost)
	if !ok || os.Geteuid() != 0 || !validID(id) || !oneOf(verb, "check", "rollback") {
		return out, errBaiduSelectedStartRefused
	}
	s, o, e := observeOwned(ctx, h)
	if e != nil || validateStoppedObservation(s) != nil {
		return out, errBaiduSelectedStartRefused
	}
	any, e := h.OpenOwned(ctx, ProductionPaths(), o, ExistingInstall)
	if e != nil {
		return out, e
	}
	defer closeOperation(any, &out, &err)
	c, ok := any.(*ownedCustody)
	if !ok {
		return out, errBaiduSelectedStartRefused
	}
	var tx Transaction
	if e = readRecord(c, "transaction.json", &tx); e != nil || tx.ID != id || tx.Owner != o {
		return out, errBaiduSelectedStartRefused
	}
	lease, s, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	out.TransactionID = id
	if tx.Operation == "stop" || tx.Operation == "start" {
		if verb != "check" || validateBaiduSelectedUnit(s.Unit) != nil {
			return out, errBaiduSelectedStartRefused
		}
		if e = h.settleBaiduVerifiedStopped(ctx, c, s, &tx); e != nil {
			return out, e
		}
		out.Status, out.Code, out.StopStatus = "stopped_same_release", "", "verified_stopped"
		return out, nil
	}
	if tx.Operation != baiduSwitchOperation {
		return out, errBaiduSelectedStartRefused
	}
	name, e := baiduAnchorName(c, id)
	if e != nil {
		return out, e
	}
	raw, e := readBounded(c.fs, name, 16<<10)
	var x baiduSwitchAnchor
	if e != nil || decodeClosed(raw, 16<<10, &x) != nil || !baiduSwitchStopSnapshot(s, x) {
		return out, errBaiduSelectedStartRefused
	}
	r, e := c.VerifyRelease(x.Original.Release)
	if e != nil {
		return out, e
	}
	ordinary, e := RenderUnit(r, o)
	if e != nil {
		return out, e
	}
	managed, e := renderBaiduManagedOptInUnit(r, o)
	if e != nil {
		return out, e
	}
	if e = h.applyBaiduProjection(ctx, c, &tx, x, r, ordinary, managed, verb); e != nil {
		return out, e
	}
	out.Code = ""
	if tx.NewUnitSHA256 == x.Original.UnitSHA256 {
		out.Status = "original_stopped"
	} else {
		out.Status = "selected_stopped"
	}
	return out, nil
}

type baiduStopWitness struct {
	release Release
	unit    UnitSnapshot
	process baiduRootProcessWitness
}

func (h *linuxHost) readBaiduStopTarget(ctx context.Context, s UnitSnapshot, r Release, o Owner) (baiduStopWitness, bool) {
	if ctx.Err() != nil || validateBaiduSelectedUnit(s) != nil || s.MainPID <= 1 || s.MainPID > uint64(^uint32(0)) ||
		s.ControlGroup != baiduFixedCgroup || s.Job != "" || s.ActiveState != "active" || s.SubState != "running" {
		return baiduStopWitness{}, false
	}
	p, ok := baiduReadRootProc(uint32(s.MainPID), r.BinarySHA256)
	if !ok || p.Actor.PID != uint32(s.MainPID) || p.Actor.Cgroup != s.ControlGroup || p.Actor.UID != o.UID || p.Actor.GID != o.GID {
		return baiduStopWitness{}, false
	}
	args, e := readSmall("/proc/"+strconv.FormatUint(s.MainPID, 10)+"/cmdline", 4096)
	post, pe := h.unit(ctx)
	again, valid := baiduReadRootProc(uint32(s.MainPID), r.BinarySHA256)
	if e != nil || pe != nil || !valid || !reflect.DeepEqual(s, post) || again != p || !exactBaiduProductArguments(args, r) {
		return baiduStopWitness{}, false
	}
	return baiduStopWitness{r, s, p}, true
}

func (h *linuxHost) sameBaiduStopTarget(ctx context.Context, prior baiduStopWitness, r Release, o Owner) bool {
	s, e := h.unit(ctx)
	if e != nil || !reflect.DeepEqual(s, prior.unit) || releaseIdentity(r) != releaseIdentity(prior.release) {
		return false
	}
	fresh, ok := h.readBaiduStopTarget(ctx, s, r, o)
	return ok && fresh.process == prior.process
}

func StopBaiduManaged(ctx context.Context, host ControllerHost) (Outcome, error) {
	h, ok := host.(*linuxHost)
	if !ok || os.Geteuid() != 0 {
		return outcome("stop", "refused", ""), errBaiduSelectedStartRefused
	}
	out, err := stopWithProfile(ctx, h, validateBaiduSelectedUnit, renderBaiduManagedOptInUnit,
		func(q context.Context, s HostSnapshot, c Custody, r Release, o Owner) (func(context.Context) error, error) {
			if s.Unit.MainPID == 0 {
				if validateStoppedObservation(s) != nil {
					return nil, errBaiduSelectedStartRefused
				}
				return func(q context.Context) error {
					stopped, e := h.Observe(q)
					if e != nil || validateStoppedObservation(stopped) != nil || !reflect.DeepEqual(stopped.Unit, s.Unit) {
						return errBaiduSelectedStartRefused
					}
					return nil
				}, nil
			}
			p, ok := h.readBaiduStopTarget(q, s.Unit, r, o)
			if !ok {
				return nil, errBaiduSelectedStartRefused
			}
			return func(ctx context.Context) error {
				_, e := h.manager(ctx, ManagerStop, nil, &p)
				return e
			}, nil
		})
	if err == nil && out.Status == "stopped_same_release" {
		out.StopStatus = "verified_stopped"
	}
	return out, err
}

// A lost response may settle only an exact already stopped projection.
// This path never has authority to start, stop again, or read Baidu credentials.
func (h *linuxHost) settleBaiduVerifiedStopped(ctx context.Context, c *ownedCustody, s HostSnapshot, tx *Transaction) error {
	var a Activation
	var installed InstallationReceipt
	if readRecord(c, "receipt.json", &installed) != nil || readRecord(c, "activation.json", &a) != nil ||
		installed.InstallID != c.ownership.InstallID || installed.Owner != c.owner || installed.RetainedData ||
		installed.Release != tx.SelectedRelease || installed.UnitSHA256 != selectedUnitHash(*tx) || tx.DesiredBoot ||
		s.BootID == "" || validateBaiduSelectedUnit(s.Unit) != nil || c.cold() != nil {
		return errBaiduSelectedStartRefused
	}
	r, e := c.VerifyRelease(installed.Release)
	if e != nil || verifyBaiduSelectedInstalledUnit(c, r, installed.Owner, installed.UnitSHA256) != nil {
		return errBaiduSelectedStartRefused
	}
	switch tx.Operation {
	case "stop":
		var prior Transaction
		if readRecord(c, path.Join("transactions", a.TransactionID+".json"), &prior) != nil {
			return errBaiduSelectedStartRefused
		}
		verification := *tx
		verification.Phase = "stop_intent"
		verification.TerminalStatus = ""
		if !oneOf(tx.Phase, "stop_intent", "completed") || validateStopIntentWithUnit(verification, a, installed, prior, s.Unit, validateBaiduSelectedUnit) != nil {
			return errBaiduSelectedStartRefused
		}
	case "start":
		if !tx.CandidateMayHaveRun || len(tx.Attempts) == 0 || tx.Attempts[0].Action != StartSelected ||
			!oneOf(tx.Phase, "candidate_may_have_run", "start_intent", "management_ready", "stopped_verified", "completed") ||
			!oneOf(a.State, "blocked", "start-authorized", "ready") || a.BootID != s.BootID ||
			!matchingActivation(a, *tx, installed.InstallID) {
			return errBaiduSelectedStartRefused
		}
	default:
		return errBaiduSelectedStartRefused
	}
	now, e := h.Observe(ctx)
	if e != nil || !reflect.DeepEqual(s, now) || c.cold() != nil {
		return errBaiduSelectedStartRefused
	}
	if tx.TerminalStatus == "stopped_same_release" {
		return c.ArchiveTerminal(*tx)
	}
	if tx.TerminalStatus != "" {
		return errBaiduSelectedStartRefused
	}
	if tx.Operation == "start" {
		if terminalAction(*tx) != StopSelected {
			if e = recordAttempt(tx, StopSelected, "observed-stopped-without-resend"); e != nil {
				return e
			}
		}
		tx.Phase = "stopped_verified"
		if e = writeRecord(c, "transaction.json", *tx); e != nil {
			return e
		}
		if e = setGate(c, tx, installed.InstallID, s.BootID, "blocked"); e != nil {
			return e
		}
	}
	return finishTransaction(c, tx, "stopped_same_release")
}
