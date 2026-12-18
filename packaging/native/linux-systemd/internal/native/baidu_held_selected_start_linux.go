package native

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"sync/atomic"
)

var errBaiduSelectedStartRefused = errors.New("baidu_selected_start_refused")

// Private one-attempt continuation for an independently authorized Baidu
// profile. Nothing in the ordinary start path constructs or calls it.
type baiduHeldSelectedStart struct{ used atomic.Bool }

func (x *baiduHeldSelectedStart) run(ctx context.Context,
	start func(context.Context) (UnitSnapshot, error),
	continueOriginal func(context.Context, UnitSnapshot) error,
) error {
	if x == nil || !x.used.CompareAndSwap(false, true) || ctx == nil || ctx.Err() != nil ||
		start == nil || continueOriginal == nil {
		return errBaiduSelectedStartRefused
	}
	u, err := start(ctx)
	if err != nil {
		return err
	} // no proof/readback/write via the continuation
	if ctx.Err() != nil || !baiduRootStartSnapshot(u) {
		return errBaiduSelectedStartRefused
	}
	return continueOriginal(ctx, u) // never repeat ManagerStart based on this result
}

func baiduRootStartSnapshot(u UnitSnapshot) bool {
	return u.MainPID > 1 && u.MainPID <= uint64(^uint32(0)) && u.ControlGroup == baiduFixedCgroup &&
		u.ActiveState == "active" && u.SubState == "running" && u.Job == "" && validateBaiduSelectedUnit(u) == nil
}

func baiduRootReadyContinuesStartup(p baiduRootStartupObservation, ready ProcessTuple) bool {
	return p.MainPID > 1 && p.MainStart != 0 && p.Invocation != ([16]byte{}) &&
		ready.PID == uint64(p.MainPID) && ready.StartTime == p.MainStart && ready.UID == p.UID &&
		ready.GID == p.GID && ready.ControlGroup == p.Cgroup && ready.ControlGroup == baiduFixedCgroup &&
		ready.ExeInode != 0 && ready.ExeSHA256 == p.ProductSHA && baiduRootStartupDigest(p.ProductSHA) &&
		ready.OwnedByMainPID
}

// No receipt, management health or success is inferred from a manager return.
// The publisher must capture the same original witness supplied by this
// session, then exact process readback must precede one same-session finish.
func baiduBindRootSelectedReadiness(ctx context.Context, start UnitSnapshot, session baiduRootStartupSession,
	publish func(context.Context, func(context.Context) (baiduRootStartupObservation, error)) error,
	readReady func(context.Context, baiduRootStartupObservation) (ProcessTuple, error),
) error {
	if ctx == nil || ctx.Err() != nil || !baiduRootStartSnapshot(start) || session.attest == nil ||
		session.confirmProduct == nil || publish == nil || readReady == nil {
		return errBaiduSelectedStartRefused
	}
	var original baiduRootStartupObservation
	seen := false
	wrapped := func(q context.Context) (out baiduRootStartupObservation, err error) {
		o, e := session.attest(q)
		if e != nil || q == nil || q.Err() != nil || ctx.Err() != nil || o.MainPID <= 1 || uint64(o.MainPID) != start.MainPID ||
			o.Cgroup != start.ControlGroup || o.MainStart == 0 || o.Invocation == ([16]byte{}) ||
			o.Active != "active" || o.Sub != "running" || o.Job != 0 ||
			seen && o != original {
			return out, errBaiduSelectedStartRefused
		}
		original, seen = o, true
		return o, nil
	}
	if err := publish(ctx, wrapped); err != nil {
		return err
	}
	if !seen || ctx.Err() != nil {
		return errBaiduSelectedStartRefused
	}
	ready, err := readReady(ctx, original)
	if err != nil || !baiduRootReadyContinuesStartup(original, ready) || ctx.Err() != nil {
		return errBaiduSelectedStartRefused
	}
	if session.confirmProduct(ctx, original, ready) != nil || ctx.Err() != nil {
		return errBaiduSelectedStartRefused
	}
	return nil
}

// Held controller assembly, after existing durable authorization and release
// of the state lock. There is no command, public approval reader, profile
// renderer, root->launcher handoff, default routing or ready settlement here.
// Main's ManagerStart's existing stock-only verification must not be bypassed.
func (h *linuxHost) runBaiduSelectedStartHeld(ctx context.Context, attempt *baiduHeldSelectedStart) error {
	if h == nil || os.Geteuid() != 0 || ctx == nil || ctx.Err() != nil || invalidBaiduRootStartupCustody(h.active) {
		return errBaiduSelectedStartRefused
	}
	c := h.active
	var activation Activation
	var tx Transaction
	var installation InstallationReceipt
	if readRecord(c, "activation.json", &activation) != nil || readRecord(c, "transaction.json", &tx) != nil ||
		readRecord(c, "receipt.json", &installation) != nil {
		return errBaiduSelectedStartRefused
	}
	release, err := c.VerifyRelease(tx.SelectedRelease)
	if err != nil {
		return errBaiduSelectedStartRefused
	}
	approved, err := c.readBaiduSelectedStartApproval(release, activation, tx, installation)
	if err != nil {
		return err
	}
	lease, err := openBaiduProductLease(tx.Owner)
	if err != nil {
		return err
	}
	defer lease.Close()
	stillApproved := func() bool {
		fresh, err := c.readBaiduSelectedStartApproval(release, activation, tx, installation)
		return err == nil && approved == fresh
	}
	var observed ProcessTuple
	err = attempt.run(ctx, func(q context.Context) (UnitSnapshot, error) {
		if !stillApproved() || q.Err() != nil {
			return UnitSnapshot{}, errBaiduSelectedStartRefused
		}
		return h.manager(q, ManagerStart, &approved, nil)
	}, func(q context.Context, start UnitSnapshot) error {
		if !stillApproved() {
			return errBaiduSelectedStartRefused
		}
		return c.withBaiduRootStartupWitness(q, approved, start, func(held context.Context, session baiduRootStartupSession) error {
			return baiduBindRootSelectedReadiness(held, start, session,
				func(q context.Context, witness func(context.Context) (baiduRootStartupObservation, error)) error {
					if !stillApproved() || q.Err() != nil {
						return errBaiduSelectedStartRefused
					}
					if err := c.publishBaiduRootStartupReceipt(q, approved, start, witness); err != nil {
						return err
					}
					_, name, ok := baiduRootReceiptPaths(c.paths.Control, tx.ID)
					if !ok {
						return errBaiduSelectedStartRefused
					}
					raw, err := readBounded(c.fs, name, 16<<10)
					receipt, de := decodeBaiduProductReceipt(raw, activation)
					actual, we := witness(q)
					now, timing := baiduRootBootNanos()
					if err != nil || de != nil || we != nil || !timing ||
						!validateBaiduRootStartupReceipt(receipt, actual, now) {
						return errBaiduSelectedStartRefused
					}
					return lease.deliver(q, raw, actual)
				},
				func(q context.Context, original baiduRootStartupObservation) (ProcessTuple, error) {
					s, e := h.Observe(q)
					if e != nil || s.BootID != original.BootID || !baiduRootStartSnapshot(s.Unit) || s.Unit.MainPID != start.MainPID || !stillApproved() {
						return ProcessTuple{}, errBaiduSelectedStartRefused
					}
					ready, err := h.observeBaiduSelectedManagementReady(q, release, tx.Owner, s.Unit)
					if err == nil {
						observed = ready
					}
					return ready, err
				})
		})
	})
	if err != nil {
		return err
	}
	return h.finishBaiduSelectedStart(ctx, c, &tx, activation, installation, release, observed)
}

const (
	baiduSelectedReviewPins = "baidu-reviewed-root-pins-v1.json"
	baiduSelectedReview     = "baidu-reviewed-profile-v1.json"
	baiduSelectedSignature  = "baidu-reviewed-profile-v1.sig"
)

// Proof files contain only the authorized configuration and digests, not the
// credential bytes. They are intentionally unavailable to the service reader.
func readBaiduSelectedProof(c *ownedCustody, name string, limit int64) ([]byte, ObjectIdentity, error) {
	bad := func() ([]byte, ObjectIdentity, error) { return nil, ObjectIdentity{}, errBaiduSelectedStartRefused }
	f, original, err := c.fs.Open(path.Join(c.paths.Control, name))
	if err != nil {
		return bad()
	}
	defer f.Close()
	if original.Kind != "file" || original.UID != 0 || original.GID != 0 || original.Mode != 0600 ||
		original.Links != 1 || original.Size <= 0 || original.Size > limit {
		return bad()
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	got, statErr := c.fs.Stat(path.Join(c.paths.Control, name))
	if err != nil || int64(len(raw)) != original.Size || statErr != nil || original != got {
		return bad()
	}
	return raw, original, nil
}

func (c *ownedCustody) readBaiduInstalledOptIn(r Release, installed InstallationReceipt) (baiduManagedReviewedUnit, error) {
	bad := func() (baiduManagedReviewedUnit, error) {
		return baiduManagedReviewedUnit{}, errBaiduSelectedStartRefused
	}
	if c == nil || c.paths != ProductionPaths() || c.guard() != nil || installed.InstallID != c.ownership.InstallID || installed.Owner != c.owner {
		return bad()
	}
	pins, pi, pErr := readBaiduSelectedProof(c, baiduSelectedReviewPins, 512)
	review, ri, rErr := readBaiduSelectedProof(c, baiduSelectedReview, 8192)
	signature, si, sErr := readBaiduSelectedProof(c, baiduSelectedSignature, ed25519.SignatureSize)
	if pErr != nil || rErr != nil || sErr != nil {
		return bad()
	}
	bound, e := bindBaiduInstalledOptIn(r, installed, pins, review, signature)
	if e != nil {
		return bad()
	}
	for name, original := range map[string]ObjectIdentity{
		baiduSelectedReviewPins: pi, baiduSelectedReview: ri, baiduSelectedSignature: si,
	} {
		now, e := c.fs.Stat(path.Join(c.paths.Control, name))
		if e != nil || original != now {
			return bad()
		}
	}
	if c.guard() != nil {
		return bad()
	}
	return bound, nil
}

func (c *ownedCustody) readBaiduSelectedStartApproval(r Release, a Activation, tx Transaction, installed InstallationReceipt) (baiduRootStartupApproval, error) {
	bound, e := c.readBaiduInstalledOptIn(r, installed)
	if e != nil {
		return baiduRootStartupApproval{}, e
	}
	unit, e := c.ReadUnit()
	if e != nil {
		return baiduRootStartupApproval{}, e
	}
	return bindBaiduSelectedStartProof(r, a, tx, installed, unit, bound)
}

func bindBaiduInstalledOptIn(r Release, installed InstallationReceipt, pins, review, signature []byte) (baiduManagedReviewedUnit, error) {
	bad := func() (baiduManagedReviewedUnit, error) {
		return baiduManagedReviewedUnit{}, errBaiduSelectedStartRefused
	}
	if installed.RetainedData || installed.Release != releaseIdentity(r) {
		return bad()
	}
	var p baiduSelectedRootPinsV1
	if decodeClosed(pins, 512, &p) != nil || p.Format != "happy-native-baidu-root-pins-v1" {
		return bad()
	}
	canonical, e := json.Marshal(p)
	key, ke := hex.DecodeString(p.Signer)
	if e != nil || !bytes.Equal(pins, canonical) || ke != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != p.Signer {
		return bad()
	}
	return verifyBaiduManagedOptIn(r, installed.Owner, baiduManagedReviewPins{
		Signer: [ed25519.PublicKeySize]byte(key), InstallID: installed.InstallID, UID: installed.Owner.UID, GID: installed.Owner.GID,
		QualificationSHA: p.QualificationSHA, ManagerSHA: p.ManagerSHA,
	}, review, signature)
}

func bindBaiduSelectedStartApproval(r Release, a Activation, tx Transaction, installed InstallationReceipt, unit, pins, review, signature []byte) (baiduRootStartupApproval, error) {
	bound, e := bindBaiduInstalledOptIn(r, installed, pins, review, signature)
	if e != nil {
		return baiduRootStartupApproval{}, e
	}
	return bindBaiduSelectedStartProof(r, a, tx, installed, unit, bound)
}

func bindBaiduSelectedStartProof(r Release, a Activation, tx Transaction, installed InstallationReceipt, unit []byte, bound baiduManagedReviewedUnit) (baiduRootStartupApproval, error) {
	bad := func() (baiduRootStartupApproval, error) {
		return baiduRootStartupApproval{}, errBaiduSelectedStartRefused
	}
	if r.ID != a.ReleaseID || digest(unit) != a.UnitSHA256 || !bytes.Equal(unit, bound.unit) || !baiduExactCredentialUnitText(unit) {
		return bad()
	}
	binding := baiduRootStartupApproval{InstallID: installed.InstallID, TransactionID: tx.ID, BootID: a.BootID, ManagerSHA: bound.approval.ManagerSHA,
		PolicySHA: bound.policySHA, ProfileSHA: bound.approval.ProfileSHA, KeySHA: bound.approval.AppKeySHA}
	if !checkBaiduRootStartupPrivate(a, tx, installed, binding) {
		return bad()
	}
	return binding, nil
}

func (h *linuxHost) observeBaiduSelectedManagementReady(ctx context.Context, r Release, o Owner, u UnitSnapshot) (ProcessTuple, error) {
	probe := func(ctx context.Context, r Release, o Owner) (ProcessHealth, error) {
		return h.healthAndOwnershipWith(ctx, r, o, func(q context.Context, r Release, o Owner) (ProcessTuple, error) {
			return h.processTupleWith(q, r, o, validateBaiduSelectedUnit, exactBaiduProductArguments)
		})
	}
	return observeManagementReadyWith(ctx, r, o, u, validateBaiduSelectedUnit, probe)
}
func exactBaiduProductArguments(raw []byte, r Release) bool {
	return string(raw) == r.Directory+"/happy\x00baidu-managed-start\x00"
}

func verifyBaiduSelectedInstalledUnit(c OwnedReader, r Release, o Owner, wantHash string) error {
	unit, err := c.ReadUnit()
	expected, re := renderBaiduManagedOptInUnit(r, o)
	if err != nil || re != nil || digest(unit) != wantHash || !bytes.Equal(unit, expected) {
		return errBaiduSelectedStartRefused
	}
	return nil
}

func (h *linuxHost) finishBaiduSelectedStart(ctx context.Context, c *ownedCustody, tx *Transaction, a Activation, installed InstallationReceipt, r Release, original ProcessTuple) error {
	if tx.DesiredBoot || !tx.CandidateMayHaveRun || !validTuple(original, r, tx.Owner) {
		return errBaiduSelectedStartRefused
	}
	s, err := h.Observe(ctx)
	if err != nil || s.BootID != a.BootID || !baiduRootStartSnapshot(s.Unit) || s.Unit.MainPID != original.PID ||
		verifyBaiduSelectedInstalledUnit(c, r, installed.Owner, installed.UnitSHA256) != nil {
		return errBaiduSelectedStartRefused
	}
	ready, err := h.observeBaiduSelectedManagementReady(ctx, r, tx.Owner, s.Unit)
	if err != nil || ready != original {
		return errBaiduSelectedStartRefused
	}
	tx.Phase = "management_ready"
	if err = writeRecord(c, "transaction.json", *tx); err != nil {
		return err
	}
	if err = setGate(c, tx, installed.InstallID, a.BootID, "ready"); err != nil {
		return err
	}
	return finishTransaction(c, tx, "running_management_ready")
}

// StartBaiduManaged commands the already reviewed static installed variant.
// A missing installed selection is a refusal, never an implicit install.
func StartBaiduManaged(ctx context.Context, host ControllerHost) (out Outcome, err error) {
	out = outcome("start", "refused", "")
	defer func() { markPartial(&out, &err) }()
	h, ok := host.(*linuxHost)
	if !ok || os.Geteuid() != 0 {
		return out, errBaiduSelectedStartRefused
	}
	c, s, installed, _, r, e := openEstablishedWith(ctx, h, validateBaiduSelectedUnit, verifyBaiduSelectedInstalledUnit)
	if e != nil {
		return out, e
	}
	defer closeOperation(c, &out, &err)
	if !validID(installed.InstallID) || s.Unit.MainPID != 0 {
		return out, errBaiduSelectedStartRefused
	}
	lock, s, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lock.Close())) }()
	if validateBaiduSelectedUnit(s.Unit) != nil {
		return out, errBaiduSelectedStartRefused
	}
	inspection, e := h.InspectAsService(ctx, r, installed.Owner)
	if e != nil {
		return out, e
	}
	if e = AdmitReleaseInspection(r, inspection, RestartAdmission); e != nil {
		return out, e
	}
	tx, e := newTransaction("start", installed, s)
	if e != nil {
		return out, e
	}
	tx.DesiredRunning = true
	if tx.DesiredBoot {
		return out, errBaiduSelectedStartRefused
	}
	if e = recordAttempt(&tx, StartSelected, "start"); e != nil {
		return out, e
	}
	owned, ok := c.(*ownedCustody)
	if !ok {
		return out, errBaiduSelectedStartRefused
	}
	// Validate the signed, installed selection before writing any start
	// intent. This prospective record is only an eligibility check; the
	// manager repeats it against the durable transaction and public gate.
	prospective := tx
	prospective.Attempts = append([]Attempt(nil), tx.Attempts...)
	prospective.Attempts[len(prospective.Attempts)-1].ObservedOutcome = "issued-unknown"
	prospective.CandidateMayHaveRun = true
	prospective.Phase = "start_intent"
	prospective.GateState = "start-authorized"
	a := activationFor(prospective, installed.InstallID, s.BootID, "start-authorized")
	if _, e = owned.readBaiduSelectedStartApproval(r, a, prospective, installed); e != nil {
		return out, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return out, e
	}
	out = transactionOutcome("start", tx)
	if e = dispatchStartIntent(c, &tx, installed.InstallID, s.BootID, lock); e != nil {
		return out, e
	}
	attempt := &baiduHeldSelectedStart{}
	if e = h.runBaiduSelectedStartHeld(ctx, attempt); e != nil {
		return out, e
	}
	var complete Transaction
	if readRecord(c, path.Join("transactions", tx.ID+".json"), &complete) != nil ||
		complete.ID != tx.ID || complete.TerminalStatus != "running_management_ready" || complete.GateState != "ready" {
		return out, errBaiduSelectedStartRefused
	}
	return completedOutcome("start", complete, false), nil
}
