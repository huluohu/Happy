package native

import (
	"context"
	"errors"
	"syscall"
	"time"
)

var errBaiduManager257Required = errors.New("baidu_managed_systemd_257_and_extended_credentials_required")

func baiduManagedVersionAndImports(version string, imports []byte, present bool) bool {
	n, err := parseManagerVersion([]byte("Version=" + version))
	if err != nil || n < 257 || !present {
		return false
	}
	mask, exact := baiduLoadCredentialArray(imports)
	return exact && mask == 0
}

func (b *baiduFixedUnitBroker) baiduManager257WithEmptyExtendedImports() bool {
	args := baiduDBusString(nil, baiduManagerInterface)
	args = baiduDBusString(baiduDBusPad(args, 4), "Version")
	reply, ok := b.call(b.manager, baiduManagerObject, baiduProperties, "Get", "ss", args)
	if !ok || reply.signature != "v" {
		return false
	}
	raw, ok := baiduUnitVariant(reply.body, "s", 4)
	version, n, valid := baiduDBusReadString(raw)
	if !ok || !valid || n != len(raw) {
		return false
	}
	imports, present := b.property(baiduServiceInterface, "ImportCredentialEx", "a(ss)", 4)
	return baiduManagedVersionAndImports(version, imports, present)
}

// Called only when selecting Baidu; no state, credentials, or unit effects
// precede this probe. Always query the fixed loaded happy.service unit on the
// same independently authenticated system-manager connection as Version.
func checkBaiduSelectionManager(parent context.Context, managerSHA, boot string) error {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	if !baiduManagedDigestValid(managerSHA) || boot == "" {
		return errBaiduManager257Required
	}
	before, ok := baiduReadRootProc(1, managerSHA)
	if !ok || before.Actor.UID != 0 || before.Actor.GID != 0 {
		return errBaiduManager257Required
	}
	c, err := connectBaiduRootStockBus(ctx)
	if err != nil {
		return errBaiduManager257Required
	}
	defer c.Close()
	bus, err := observeBaiduBrokerManager(ctx, c, syscall.Ucred{Pid: 1})
	if err != nil {
		return errBaiduManager257Required
	}
	deadline, _ := ctx.Deadline()
	if c.SetDeadline(deadline) != nil {
		return errBaiduManager257Required
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	b := &baiduFixedUnitBroker{c: c, r: bus.Reader, ctx: ctx, manager: bus.Name, client: bus.Client, serial: bus.LastSerial}
	u, ok := b.call(b.manager, baiduManagerObject, baiduManagerInterface, "GetUnit", "s", baiduDBusString(nil, baiduFixedUnit))
	fixed, n, valid := baiduDBusReadString(u.body)
	if !ok || !valid || u.signature != "o" || n != len(u.body) || fixed != baiduFixedUnitObject ||
		!b.baiduManager257WithEmptyExtendedImports() || !b.retainedManager() {
		return errBaiduManager257Required
	}
	after, ok := baiduReadRootProc(1, managerSHA)
	now, be := bootID()
	peer, pe := baiduBusPeer(c)
	if !ok || before != after || be != nil || now != boot || pe != nil || peer != (syscall.Ucred{Pid: 1}) || ctx.Err() != nil {
		return errBaiduManager257Required
	}
	return nil
}
