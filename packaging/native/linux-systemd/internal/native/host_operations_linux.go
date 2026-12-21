//go:build linux

package native

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type boundedOutput struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := b.limit - b.Len()
	if n > remaining {
		b.overflow = true
		if remaining > 0 {
			_, _ = b.Buffer.Write(p[:remaining])
		}
		return n, errors.New("command_output_limit")
	}
	return b.Buffer.Write(p)
}

// Execute the exact verified open executable via the child descriptor, never a
// shell, PATH lookup, user-controlled command, inherited environment or stderr.
func runDescriptor(ctx context.Context, file *os.File, argv0 string, args []string, credential *syscall.Credential, limit int, budget time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.Args[0] = argv0
	cmd.ExtraFiles = []*os.File{file}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=/nonexistent"}
	cmd.Dir = "/"
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if credential != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	}
	out := &boundedOutput{limit: limit}
	cmd.Stdout = out
	if e := cmd.Start(); e != nil {
		return nil, &commandExecutionError{Started: false, Cause: e}
	}
	if e := cmd.Wait(); e != nil {
		return nil, &commandExecutionError{Started: true, Cause: e}
	}
	if ctx.Err() != nil {
		return nil, &commandExecutionError{Started: true, Cause: ctx.Err()}
	}
	if out.overflow {
		return nil, &commandExecutionError{Started: true, Cause: errors.New("command_output_limit")}
	}
	return out.Bytes(), nil
}
func (h *linuxHost) filesystem() *linuxFS {
	return &linuxFS{paths: ProductionPaths(), owner: h.owner, anchors: map[string]ObjectIdentity{}}
}
func (h *linuxHost) selectServiceUser(ctx context.Context, name string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if !accountName.MatchString(name) {
		return errors.New("service_user_invalid")
	}
	fs := h.filesystem()
	raw, e := readBounded(fs, "/etc/passwd", 1<<20)
	if e != nil {
		return e
	}
	var owner Owner
	found := 0
	for _, line := range strings.Split(string(raw), "\n") {
		v := strings.Split(line, ":")
		if len(v) == 7 && v[0] == name {
			uid, e := strconv.ParseUint(v[2], 10, 32)
			if e != nil {
				return e
			}
			gid, e := strconv.ParseUint(v[3], 10, 32)
			if e != nil {
				return e
			}
			owner = Owner{Name: name, UID: uint32(uid), GID: uint32(gid)}
			found++
		}
	}
	if found != 1 {
		return errors.New("service_user_not_unique")
	}
	if _, e = localAccount(fs, owner); e != nil {
		return e
	}
	h.owner = owner
	return nil
}
func (h *linuxHost) accountFromOwnership() error {
	raw, e := readBounded(h.filesystem(), path.Join(ProductionPaths().Control, "ownership.json"), ownershipLimit)
	if errors.Is(e, os.ErrNotExist) {
		if h.owner.UID == 0 {
			return errors.New("service_user_required")
		}
		return nil
	}
	if e != nil {
		return e
	}
	if e = validateRecord("ownership.json", raw); e != nil {
		return e
	}
	var r OwnershipRecord
	if e = decodeClosed(raw, ownershipLimit, &r); e != nil {
		return e
	}
	if h.owner.UID != 0 && h.owner != r.Owner {
		return errors.New("service_owner_changed")
	}
	h.owner = r.Owner
	return nil
}
func (h *linuxHost) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root_controller_required")
	}
	f, s, e := h.filesystem().Open("/usr/bin/systemctl")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if s.UID != 0 || s.GID != 0 || s.Mode&0111 == 0 {
		return nil, errors.New("systemctl_not_trusted")
	}
	return runDescriptor(ctx, f, "/usr/bin/systemctl", append([]string{"--system", "--no-pager", "--no-ask-password"}, args...), nil, 64<<10, 35*time.Second)
}
func (h *linuxHost) unit(ctx context.Context) (UnitSnapshot, error) {
	raw, e := h.systemctl(ctx, "show", "--all", "--property="+unitProperties, "happy.service")
	if e != nil {
		return UnitSnapshot{}, e
	}
	return ParseUnitSnapshot(raw)
}
func readSmall(name string, limit int64) ([]byte, error) {
	f, e := os.Open(name)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("observation_unreadable_or_oversized")
	}
	return b, nil
}
func bootID() (string, error) {
	b, e := readSmall("/proc/sys/kernel/random/boot_id", 128)
	if e != nil {
		return "", e
	}
	s := strings.TrimSpace(string(b))
	if len(s) != 36 {
		return "", errors.New("boot_id_invalid")
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return "", errors.New("boot_id_invalid")
			}
		} else if !strings.ContainsRune("0123456789abcdef", c) {
			return "", errors.New("boot_id_invalid")
		}
	}
	return s, nil
}
func nativeSystemdEnvironment() error {
	b, e := readSmall("/proc/1/comm", 128)
	if e != nil || strings.TrimSpace(string(b)) != "systemd" {
		return errors.New("systemd_system_instance_required")
	}
	if _, e = os.Lstat("/run/systemd/container"); e == nil {
		return errors.New("container_not_supported")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	for _, n := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, e = os.Lstat(n); e == nil {
			return errors.New("container_not_supported")
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	b, e = readSmall("/proc/sys/kernel/osrelease", 1024)
	if e != nil {
		return e
	}
	if strings.Contains(strings.ToLower(string(b)), "microsoft") {
		return errors.New("wsl_not_supported")
	}
	return nil
}
func (h *linuxHost) Observe(ctx context.Context) (HostSnapshot, error) {
	s := HostSnapshot{OS: runtime.GOOS, Arch: runtime.GOARCH, Paths: []PathObservation{}}
	if e := ctx.Err(); e != nil {
		return s, e
	}
	if e := nativeSystemdEnvironment(); e != nil {
		return s, e
	}
	if e := h.accountFromOwnership(); e != nil {
		return s, e
	}
	fs := h.filesystem()
	var e error
	s.Account, e = localAccount(fs, h.owner)
	if e != nil {
		return s, e
	}
	s.BootID, e = bootID()
	if e != nil {
		return s, e
	}
	raw, e := h.systemctl(ctx, "show", "--all", "--property=Version")
	if e != nil {
		return s, e
	}
	s.SystemdVersion, e = parseManagerVersion(raw)
	if e != nil {
		return s, e
	}
	s.Unit, e = h.unit(ctx)
	if e != nil {
		return s, e
	}
	if e = h.verifyUnitFiles(s.Unit); e != nil {
		return s, e
	}
	p := ProductionPaths()
	for _, n := range []string{p.Control, path.Dir(p.Releases), p.Releases, p.Data, p.Activation, p.Unit, p.Unit + ".d"} {
		id, e := fs.Stat(n)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return s, e
		}
		s.Paths = append(s.Paths, PathObservation{Path: n, Exists: e == nil, Identity: id})
	}
	s.CgroupEmpty, e = cgroupEmpty(s.Unit.ControlGroup)
	if e != nil {
		return s, e
	}
	s.ProductProcessAbsent, e = productProcessAbsent()
	if e != nil {
		return s, e
	}
	s.StoppedVerified = s.Unit.ActiveState == "inactive" && s.Unit.SubState == "dead" && s.Unit.MainPID == 0 && s.Unit.Job == "" && s.CgroupEmpty && s.ProductProcessAbsent
	return s, nil
}

func managerOwnsUnitContent(observed, chosen string, pending bool, prior string) bool {
	return chosen != "" && (observed == chosen || pending && observed == prior)
}

// Only owned enablement at the fixed target is accepted. Every other matching
// link, alias, transient/vendor definition and drop-in is an ownership conflict.
// A ready gate plus its archived transaction must account for the boot intent.
func (h *linuxHost) verifyUnitFiles(u UnitSnapshot) error {
	if len(u.DropInPaths) > 0 || len(u.Triggers) > 0 || len(u.TriggeredBy) > 0 {
		return errors.New("foreign_unit_relationship")
	}
	p := ProductionPaths()
	fs := h.filesystem()
	var receipt InstallationReceipt
	owned := false
	raw, e := readBounded(fs, path.Join(p.Control, "receipt.json"), transactionLimit)
	if e == nil {
		if e = validateRecord("receipt.json", raw); e != nil {
			return e
		}
		if e = decodeClosed(raw, transactionLimit, &receipt); e != nil {
			return e
		}
		owned = true
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	var tx Transaction
	hasTx := false
	raw, e = readBounded(fs, path.Join(p.Control, "transaction.json"), transactionLimit)
	if e == nil {
		if e = validateRecord("transaction.json", raw); e != nil {
			return e
		}
		if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
			return e
		}
		hasTx = true
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	// During an owned install, the exact unit is transaction-bound before receipt.
	expected := ""
	if owned {
		expected = receipt.UnitSHA256
	}
	if hasTx && tx.Owner == h.owner && tx.NewUnitSHA256 != "" {
		expected = tx.NewUnitSHA256
	}
	if u.LoadState != "not-found" {
		if u.FragmentPath != p.Unit || expected == "" {
			return errors.New("foreign_unit_definition")
		}
	}
	if b, e := readBounded(fs, p.Unit, 64<<10); e == nil {
		sum := digest(b)
		if !managerOwnsUnitContent(sum, expected, hasTx, tx.OldUnitSHA256) {
			return errors.New("unit_content_not_owned")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	for _, base := range []string{"/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient", "/run/systemd/generator.early", "/etc/systemd/system", "/etc/systemd/system.attached", "/run/systemd/system", "/run/systemd/system.attached", "/run/systemd/generator", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/generator.late"} {
		root, e := os.OpenRoot(base)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		e = scanUnitLinks(root, ".", 0, func(name, target string) error {
			absolute := path.Join(base, name)
			if base == "/etc/systemd/system" && name == "multi-user.target.wants/happy.service" && (target == "../happy.service" || target == p.Unit) && owned {
				if hasTx && tx.Owner == h.owner && tx.DesiredBoot {
					return nil
				}
				var a Activation
				b, e := readBounded(fs, p.Activation, 16<<10)
				if e != nil {
					return e
				}
				if e = validateRecord("activation.json", b); e != nil {
					return e
				}
				if e = decodeClosed(b, 16<<10, &a); e != nil {
					return e
				}
				b, e = readBounded(fs, path.Join(p.Control, "transactions", a.TransactionID+".json"), transactionLimit)
				if e != nil {
					return e
				}
				var prior Transaction
				if e = decodeClosed(b, transactionLimit, &prior); e != nil {
					return e
				}
				if archivedBootLinkAuthorized(a, receipt, prior) {
					return nil
				}
			}
			if absolute == p.Unit && target == "" && expected != "" {
				return nil
			}
			return errors.New("foreign_unit_or_enablement")
		})
		root.Close()
		if e != nil {
			return e
		}
	}
	return nil
}
func (h *linuxHost) Manager(ctx context.Context, action ManagerAction) (UnitSnapshot, error) {
	return h.manager(ctx, action, nil, nil)
}

func (h *linuxHost) manager(ctx context.Context, action ManagerAction, baidu *baiduRootStartupApproval, stop *baiduStopWitness) (UnitSnapshot, error) {
	if baidu != nil && action != ManagerStart || stop != nil && action != ManagerStop {
		return UnitSnapshot{}, errBaiduSelectedStartRefused
	}
	if h.active == nil {
		return UnitSnapshot{}, errors.New("operation_lock_required")
	}
	if e := h.active.guard(); e != nil {
		return UnitSnapshot{}, e
	}
	if !oneOf(string(action), string(ManagerReload), string(ManagerDisable), string(ManagerStop), string(ManagerStart), string(ManagerEnable)) {
		return UnitSnapshot{}, errors.New("manager_action_invalid")
	}
	s, e := h.unit(ctx)
	if e != nil {
		return s, e
	}
	if e = h.verifyUnitFiles(s); e != nil {
		return s, e
	}
	fs := h.filesystem()
	raw, e := readBounded(fs, path.Join(ProductionPaths().Control, "transaction.json"), transactionLimit)
	if e != nil {
		return s, e
	}
	if e = validateRecord("transaction.json", raw); e != nil {
		return s, e
	}
	var tx Transaction
	if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
		return s, e
	}
	if tx.Owner != h.owner || tx.TerminalStatus != "" {
		return s, errors.New("manager_transaction_required")
	}
	var a Activation
	raw, e = readBounded(fs, ProductionPaths().Activation, 16<<10)
	if e != nil {
		return s, e
	}
	if e = validateRecord("activation.json", raw); e != nil {
		return s, e
	}
	if e = decodeClosed(raw, 16<<10, &a); e != nil {
		return s, e
	}
	if action == ManagerStop && tx.Operation == "stop" && len(tx.Attempts) == 0 {
		var receipt InstallationReceipt
		var prior Transaction
		raw, e = readBounded(fs, path.Join(ProductionPaths().Control, "receipt.json"), transactionLimit)
		if e != nil {
			return s, e
		}
		if e = validateRecord("receipt.json", raw); e != nil {
			return s, e
		}
		if e = decodeClosed(raw, transactionLimit, &receipt); e != nil {
			return s, e
		}
		raw, e = readBounded(fs, path.Join(ProductionPaths().Control, "transactions", a.TransactionID+".json"), transactionLimit)
		if e != nil {
			return s, e
		}
		if e = validateRecord("transaction.json", raw); e != nil {
			return s, e
		}
		if e = decodeClosed(raw, transactionLimit, &prior); e != nil {
			return s, e
		}
		unit := validateOwnedUnit
		if stop != nil {
			unit = validateBaiduSelectedUnit
		}
		if e = validateStopIntentWithUnit(tx, a, receipt, prior, s, unit); e != nil {
			return s, e
		}
		if stop != nil {
			r, e := h.active.VerifyRelease(receipt.Release)
			if e != nil || verifyBaiduSelectedInstalledUnit(h.active, r, tx.Owner, receipt.UnitSHA256) != nil ||
				!h.sameBaiduStopTarget(ctx, *stop, r, tx.Owner) {
				return s, errBaiduSelectedStartRefused
			}
		}
	} else if action == ManagerStart || action == ManagerEnable {
		var receipt InstallationReceipt
		if e = readRecord(h.active, "receipt.json", &receipt); e != nil {
			return s, e
		}
		current, e := h.Observe(ctx)
		if e != nil {
			return s, e
		}
		unit := validateOwnedUnit
		if baidu != nil {
			unit = validateBaiduSelectedUnit
		}
		if e = validateExecutableManagerWithUnit(action, tx, a, receipt, current, unit); e != nil {
			return s, e
		}
		r, e := h.active.VerifyRelease(tx.SelectedRelease)
		if e != nil {
			return s, e
		}
		if baidu == nil {
			if e = verifySelectedUnit(h.active, r, tx.Owner, selectedUnitHash(tx)); e != nil {
				return s, e
			}
		} else if selected, e := h.active.readBaiduSelectedStartApproval(r, a, tx, receipt); e != nil || selected != *baidu {
			return s, errBaiduSelectedStartRefused
		}
		if action == ManagerStart && h.active.state != nil {
			return s, errors.New("state_lock_must_be_released_before_start")
		}
		if action == ManagerEnable {
			if e = verifyManagementReady(ctx, h, r, tx.Owner, current.Unit); e != nil {
				return s, e
			}
			if current.Unit.UnitFileState == "enabled" {
				return current.Unit, nil
			}
		}
		if baidu == nil {
			if e = h.verifyLoadedDefinition(ctx, r, tx.Owner); e != nil {
				return s, e
			}
		} else {
			if e = h.verifyBaiduSelectedLoadedDefinition(ctx, r, tx.Owner, a, current, *baidu); e != nil {
				return s, e
			}
			if selected, e := h.active.readBaiduSelectedStartApproval(r, a, tx, receipt); e != nil || selected != *baidu {
				return s, errBaiduSelectedStartRefused
			}
		}
	} else if a.State != "blocked" || a.TransactionID != tx.ID {
		return s, errors.New("blocked_transaction_gate_required")
	}
	if action == ManagerReload && removalTransaction(tx) {
		current, e := h.Observe(ctx)
		if e != nil {
			return s, e
		}
		if e = verifyRemovalReload(h.active, tx, h.active.ownership.InstallID, current); e != nil {
			return s, e
		}
	}
	private, e := h.active.ReadRecord("transaction.json")
	if e != nil {
		return s, e
	}
	if !bytes.Equal(private, mustJSON(tx)) {
		return s, errors.New("manager_transaction_changed")
	}
	if e = establishPrivateDurability(fs, path.Join(ProductionPaths().Control, "transaction.json"), private); e != nil {
		return s, e
	}
	command := string(action)
	args := []string{command, "happy.service"}
	if action == ManagerReload {
		args = []string{"daemon-reload"}
	}
	if stop != nil && !h.sameBaiduStopTarget(ctx, *stop, stop.release, tx.Owner) {
		return s, errBaiduSelectedStartRefused
	}
	if _, e = h.systemctl(ctx, args...); e != nil {
		return UnitSnapshot{}, managerMutationError(e)
	}
	observed, e := h.unit(ctx)
	if e != nil {
		return UnitSnapshot{}, uncertainOutcome(e)
	}
	if action == ManagerReload && removalTransaction(tx) {
		current, e := h.Observe(ctx)
		if e != nil {
			return observed, uncertainOutcome(e)
		}
		if e = verifyRemoved(ctx, h, h.active, tx, h.active.ownership.InstallID, current); e != nil {
			return observed, uncertainOutcome(e)
		}
	} else if action == ManagerReload {
		if e := verifyManagerReloadSelection(tx, a, h.active.ownership.InstallID, h.active.VerifyRelease, func(r Release, want string) error {
			return verifySelectedUnit(h.active, r, tx.Owner, want)
		}, func(r Release) error {
			return h.verifyLoadedDefinition(ctx, r, tx.Owner)
		}, func() error {
			return h.verifyRecoveryReloadProof(ctx, tx, a)
		}); e != nil {
			return observed, uncertainOutcome(e)
		}
	}
	return observed, nil
}

func (h *linuxHost) verifyRecoveryReloadProof(ctx context.Context, tx Transaction, before Activation) error {
	c := h.active
	bad := errors.New("reload_forward_recovery_unverified")
	var intent forwardCutoverIntent
	var gate Activation
	if err := readRecord(c, forwardCutoverIntentName(tx.ID), &intent); err != nil {
		return errors.Join(bad, err)
	}
	if err := readRecord(c, "activation.json", &gate); err != nil || gate != before {
		return errors.Join(bad, err)
	}
	current, err := h.Observe(ctx)
	if err != nil {
		return err
	}
	if err := verifyForwardExchangeBlocked(intent, c.ownership, tx, gate, current); err != nil {
		return errors.Join(bad, err)
	}
	if err := validateOwnedUnit(current.Unit); err != nil {
		return errors.Join(bad, err)
	}
	// The explicit caller independently verifies the active restored
	// inventory before and after this reload. Also bind this dispatch to
	// the actual exchanged layout and preserved failed tree.
	return h.verifyRetainedForwardRecovery(ctx, c, intent)
}

// Verify the unit that the reload is meant to load, without publishing a
// selection. In an upgrade's selection_intent, the on-disk unit already
// targets the new release, while the verified receipt and blocked activation
// still deliberately bind the old release.
func verifyManagerReloadSelection(tx Transaction, a Activation, installID string, verify func(ReleaseIdentity) (Release, error), checkStaged func(Release, string) error, checkLoaded func(Release) error, verifyRecovery func() error) error {
	want := tx.SelectedRelease
	stagedHash := ""
	switch tx.Phase {
	case "selection_intent":
		if tx.Operation != "upgrade" || tx.TerminalStatus != "" || tx.CandidateMayHaveRun ||
			tx.GateState != "blocked" || a.State != "blocked" || !matchingActivation(a, tx, installID) ||
			tx.SelectedRelease != tx.OldRelease || tx.OldRelease == tx.NewRelease ||
			tx.OldUnitSHA256 == tx.NewUnitSHA256 || !hashPattern.MatchString(tx.NewUnitSHA256) ||
			!hashPattern.MatchString(tx.StoppedInventorySHA256) ||
			tx.BackupReceipt != path.Join("backups", tx.ID, "verified.json") {
			return errors.New("reload_selection_unverified")
		}
		want, stagedHash = tx.NewRelease, tx.NewUnitSHA256
	case forwardRecoveryExchangePhase:
		if tx.Operation != "upgrade" || tx.TerminalStatus != "" || !tx.CandidateMayHaveRun ||
			tx.GateState != "blocked" || a.State != "blocked" || !matchingActivation(a, tx, installID) ||
			tx.SelectedRelease != tx.NewRelease || tx.OldRelease == tx.NewRelease ||
			tx.OldUnitSHA256 == tx.NewUnitSHA256 || !hashPattern.MatchString(tx.OldUnitSHA256) ||
			verifyRecovery == nil {
			return errors.New("reload_forward_recovery_unverified")
		}
		if err := verifyRecovery(); err != nil {
			return err
		}
		want, stagedHash = tx.OldRelease, tx.OldUnitSHA256
	}
	r, err := verify(want)
	if err != nil {
		return err
	}
	if stagedHash != "" {
		if err := checkStaged(r, stagedHash); err != nil {
			return err
		}
	}
	return checkLoaded(r)
}
func openTrustedProgram(fs *linuxFS, r Release, name string) (*os.File, ObjectIdentity, error) {
	if e := validateRelease(r); e != nil {
		return nil, ObjectIdentity{}, e
	}
	if name != "happy" && name != "happy-native" {
		return nil, ObjectIdentity{}, errors.New("program_invalid")
	}
	f, s, e := fs.Open(path.Join(r.Directory, name))
	if e != nil {
		return nil, s, e
	}
	if s.Mode != 0755 || s.UID != 0 || s.GID != 0 || s.Links != 1 || s.Size > maxProgramBytes {
		f.Close()
		return nil, s, errors.New("program_custody_invalid")
	}
	return f, s, nil
}

func verifyProgram(fs *linuxFS, r Release, name string) (*os.File, ObjectIdentity, error) {
	f, s, e := openTrustedProgram(fs, r, name)
	if e != nil {
		return nil, s, e
	}
	want := r.BinarySHA256
	if name == "happy-native" {
		want = r.HelperSHA256
	}
	hash, e := hashFile(f, s.Size)
	if e != nil || hash != want {
		f.Close()
		return nil, s, errors.New("program_digest_mismatch")
	}
	after, e := fs.Stat(path.Join(r.Directory, name))
	if e != nil || after != s {
		f.Close()
		return nil, s, errors.New("program_replaced")
	}
	return f, s, nil
}

func (h *linuxHost) InspectAsService(ctx context.Context, r Release, owner Owner) (Inspection, error) {
	raw, err := h.inspectProductAsService(ctx, r, owner, inspectionArgumentsForRelease(r), 16<<10)
	if err != nil {
		return Inspection{}, err
	}
	return parseReleaseInspection(r, raw)
}

func (h *linuxHost) InspectUpgradeUserMediaAsService(ctx context.Context, r Release, owner Owner) (string, error) {
	registration, err := upgradeFolderCheckNeeded(h.filesystem(), owner)
	if err != nil || registration == "" {
		return "", err
	}
	return h.inspectPinnedMedia(ctx, r, owner, registration)
}

func (h *linuxHost) inspectPinnedMedia(ctx context.Context, r Release, owner Owner, registration string) (string, error) {
	if !hashPattern.MatchString(registration) {
		return "", errUpgradeUserMediaUnavailable
	}
	// An older target that does not recognize this command cannot grant a
	// managed upgrade of an externally enrolled folder store.
	raw, err := h.inspectProductAsService(ctx, r, owner, []string{upgradeUserMediaCommand, "--data", ProductionPaths().Data, "--registration-sha256", registration}, 256)
	if err != nil {
		return "", errUpgradeUserMediaUnavailable
	}
	return parseUpgradeUserMediaObservation(raw)
}

func (h *linuxHost) inspectProductAsService(ctx context.Context, r Release, owner Owner, args []string, limit int) ([]byte, error) {
	credentials, e := inspectionCredentials(owner)
	if e != nil {
		return nil, e
	}
	if owner != h.owner {
		return nil, errors.New("inspector_owner_mismatch")
	}
	if _, e = localAccount(h.filesystem(), owner); e != nil {
		return nil, e
	}
	f, _, e := verifyProgram(h.filesystem(), r, "happy")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return runDescriptor(ctx, f, path.Join(r.Directory, "happy"), args, &syscall.Credential{Uid: credentials.UID, Gid: credentials.GID, Groups: credentials.Groups}, limit, 15*time.Second)
}
func productProcessAbsent() (bool, error) {
	entries, e := os.ReadDir("/proc")
	if e != nil {
		return false, e
	}
	if len(entries) > 100000 {
		return false, errors.New("proc_entry_limit")
	}
	for _, v := range entries {
		if _, e := strconv.ParseUint(v.Name(), 10, 32); e != nil {
			continue
		}
		b, e := readSmall("/proc/"+v.Name()+"/cmdline", 64<<10)
		if errors.Is(e, os.ErrNotExist) || errors.Is(e, syscall.ESRCH) {
			continue
		}
		if e != nil {
			return false, e
		}
		args := strings.Split(string(b), "\x00")
		if len(args) > 0 && strings.HasPrefix(args[0], ProductionPaths().Releases+"/") && path.Base(args[0]) == "happy" {
			return false, nil
		}
		for i, a := range args {
			if (a == "-data" || a == "--data") && i+1 < len(args) && args[i+1] == ProductionPaths().Data || a == "-data="+ProductionPaths().Data || a == "--data="+ProductionPaths().Data {
				return false, nil
			}
		}
	}
	return true, nil
}

func (h *linuxHost) installationPortAvailable(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	tcp, e := readSmall("/proc/net/tcp", 8<<20)
	if e != nil {
		return e
	}
	tcp6, e := readSmall("/proc/net/tcp6", 8<<20)
	if e != nil {
		return e
	}
	return managementPortAvailable(tcp, tcp6)
}

func (h *linuxHost) verifyLoadedDefinition(ctx context.Context, r Release, o Owner) error {
	raw, e := h.systemctl(ctx, "show", "--all", "--property="+definitionProperties, "happy.service")
	if e != nil {
		return e
	}
	return validateLoadedDefinitionWithTypedEnvironmentFiles(raw, r, o, func() ([]byte, error) {
		return h.observeEmptyEnvironmentFiles(ctx, raw, r, o)
	})
}

func (h *linuxHost) observeEmptyEnvironmentFiles(ctx context.Context, definition []byte, r Release, o Owner) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	if os.Geteuid() != 0 {
		return nil, errors.New("root_controller_required")
	}
	const binary = "/usr/bin/busctl"
	f, ident, e := h.filesystem().Open(binary)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	if ident.UID != 0 || ident.GID != 0 || ident.Mode&0111 == 0 || ident.Mode&0022 != 0 || ident.Kind != "file" {
		return nil, errors.New("busctl_not_trusted")
	}
	bus := func(args ...string) ([]byte, error) {
		return runDescriptor(ctx, f, binary, append([]string{"--system", "--no-pager"}, args...), nil, 256, 10*time.Second)
	}
	const destination = "org.freedesktop.systemd1"
	owner := func() (string, error) {
		reply, e := bus("call", "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", "s", destination)
		if e != nil {
			return "", e
		}
		return systemdBusOwner(reply)
	}
	want, e := RenderUnit(r, o)
	if e != nil {
		return nil, e
	}
	unitPath := ProductionPaths().Unit
	unit := func() (UnitSnapshot, ObjectIdentity, error) {
		s, e := h.unit(ctx)
		if e != nil {
			return s, ObjectIdentity{}, e
		}
		if e = validateOwnedUnit(s); e != nil {
			return s, ObjectIdentity{}, e
		}
		if e = h.verifyUnitFiles(s); e != nil {
			return s, ObjectIdentity{}, e
		}
		fs := h.filesystem()
		a, e := fs.Stat(unitPath)
		if e != nil {
			return s, a, e
		}
		raw, e := readBounded(fs, unitPath, 64<<10)
		if e != nil || !bytes.Equal(raw, want) {
			return s, a, errors.New("manager_unit_definition_changed")
		}
		b, e := fs.Stat(unitPath)
		if e != nil || b != a {
			return s, a, errors.New("manager_unit_identity_changed")
		}
		return s, a, nil
	}
	boundOwner, e := owner()
	if e != nil {
		return nil, e
	}
	before, identity, e := unit()
	if e != nil {
		return nil, e
	}
	proof, e := bus("get-property", boundOwner, "/org/freedesktop/systemd1/unit/happy_2eservice", "org.freedesktop.systemd1.Service", "EnvironmentFiles")
	if e != nil {
		return nil, e
	}
	current, e := h.systemctl(ctx, "show", "--all", "--property="+definitionProperties, "happy.service")
	if e != nil {
		return nil, e
	}
	after, newIdentity, e := unit()
	if e != nil {
		return nil, e
	}
	currentOwner, e := owner()
	if e != nil {
		return nil, e
	}
	beforeStamp := managerDefinitionStamp{owner: boundOwner, definition: definition, unit: before, file: identity}
	afterStamp := managerDefinitionStamp{owner: currentOwner, definition: current, unit: after, file: newIdentity}
	if e = verifyStableDefinitionStamp(beforeStamp, afterStamp); e != nil {
		return nil, e
	}
	return proof, nil
}
