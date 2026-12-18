package native

import (
	"bytes"
	"context"
	"path"
	"reflect"
	"syscall"
	"time"
)

// The ordinary manager path cannot select these commands. This branch is
// usable only under the existing root transaction with a separately verified
// Baidu proof and before PID1 loads either fixed credential for the new process.
func (h *linuxHost) verifyBaiduSelectedLoadedDefinition(parent context.Context, r Release, o Owner, a Activation, stopped HostSnapshot, reviewed baiduRootStartupApproval) error {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	if validateStoppedObservation(stopped) != nil || validateBaiduSelectedUnit(stopped.Unit) != nil {
		return errBaiduSelectedStartRefused
	}
	originalUnit, err := h.active.ReadUnit()
	if err != nil || digest(originalUnit) != a.UnitSHA256 || !baiduExactCredentialUnitText(originalUnit) {
		return errBaiduSelectedStartRefused
	}
	manager, ok := baiduReadRootProc(1, reviewed.ManagerSHA)
	if !ok || manager.Actor.UID != 0 || manager.Actor.GID != 0 {
		return errBaiduSelectedStartRefused
	}
	conn, err := connectBaiduRootStockBus(ctx)
	if err != nil {
		return errBaiduSelectedStartRefused
	}
	defer conn.Close()
	bus, err := observeBaiduBrokerManager(ctx, conn, syscall.Ucred{Pid: 1})
	if err != nil {
		return errBaiduSelectedStartRefused
	}
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errBaiduSelectedStartRefused
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	b := &baiduFixedUnitBroker{c: conn, r: bus.Reader, ctx: ctx, manager: bus.Name, client: bus.Client, serial: bus.LastSerial}
	u, ok := b.call(b.manager, baiduManagerObject, baiduManagerInterface, "GetUnit", "s", baiduDBusString(nil, baiduFixedUnit))
	fixed, n, okName := baiduDBusReadString(u.body)
	if !ok || !okName || u.signature != "o" || n != len(u.body) || fixed != baiduFixedUnitObject {
		return errBaiduSelectedStartRefused
	}
	emptyEnvironmentFiles := func() bool {
		env, ok := b.property(baiduServiceInterface, "EnvironmentFiles", "a(sb)", 4)
		return ok && len(env) == 4 && baiduDBusZero(env)
	}
	loaded := func() bool {
		for _, p := range []struct{ name, sig string }{
			{"Transient", "b"}, {"NeedDaemonReload", "b"}, {"DropInPaths", "as"},
		} {
			raw, ok := b.property(baiduUnitInterface, p.name, p.sig, 4)
			if !ok || len(raw) != 4 || !baiduDBusZero(raw) {
				return false
			}
		}
		return emptyEnvironmentFiles() && b.baiduManager257WithEmptyExtendedImports() && b.baiduLoadedCredentialSources() && b.retainedManager()
	}
	if !loaded() {
		return errBaiduSelectedStartRefused
	}
	definition, err := h.systemctl(ctx, "show", "--all", "--property="+definitionProperties, baiduFixedUnit)
	if err != nil || checkBaiduSelectedCommands(definition, r, o, emptyEnvironmentFiles) != nil {
		return errBaiduSelectedStartRefused
	}
	after, e := h.Observe(ctx)
	unit, ue := h.active.ReadUnit()
	atBoot, be := bootID()
	freshManager, fk := baiduReadRootProc(1, reviewed.ManagerSHA)
	peer, pe := baiduBusPeer(conn)
	if e != nil || ue != nil || be != nil || pe != nil || !fk || atBoot != reviewed.BootID ||
		ctx.Err() != nil || !bytes.Equal(originalUnit, unit) || validateStoppedObservation(after) != nil || validateBaiduSelectedUnit(after.Unit) != nil || !reflect.DeepEqual(stopped.Unit, after.Unit) ||
		freshManager != manager || peer != (syscall.Ucred{Pid: 1}) || !loaded() {
		return errBaiduSelectedStartRefused
	}
	return nil
}

func checkBaiduSelectedCommands(raw []byte, r Release, o Owner, emptyEnvironmentFiles func() bool) error {
	helper := path.Join(r.Directory, "happy-native")
	var proof func() error
	if emptyEnvironmentFiles != nil {
		proof = func() error {
			if !emptyEnvironmentFiles() {
				return errBaiduSelectedStartRefused
			}
			return nil
		}
	}
	return validateLoadedDefinitionWithFixedCommands(raw, o, path.Join(r.Directory, "happy")+" baidu-managed-start",
		helper+" baidu-managed-service-check", proof)
}
