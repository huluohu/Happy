//go:build linux && happy_managed_stcp_helper

package frpingress

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	frpcfg "github.com/fatedier/frp/pkg/config/v1"
	"golang.org/x/sys/unix"
)

// Only sealed anonymous copies reach the stock config reader; it cannot
// reopen a pathname that points somewhere other than the reviewed bytes.
func managedHelperSealed(name string, raw []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	if n, err := f.Write(raw); err != nil || n != len(raw) {
		f.Close()
		return nil, ErrRetirementUnavailable
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func managedHelperExecutableDigest() ([32]byte, error) {
	var result [32]byte
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return result, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return result, err
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}

// RunManagedFRPHelper is the fixed hidden helper process entrypoint. FDs are
// inherited from an already authenticated owner launcher, never opened by
// user paths or a public listener: 3 bootstrap, 4 confirmation, 5 receipt,
// 6 existing enrolled manager directory. There is no install or fallback.
func RunManagedFRPHelper(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrRetirementUnavailable
	}
	boot, err := ordinaryInheritedPipe(3, false)
	if err != nil {
		return err
	}
	defer boot.Close()
	in, err := ordinaryInheritedPipe(4, false)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := ordinaryInheritedPipe(5, true)
	if err != nil {
		return err
	}
	defer out.Close()
	bi, be := boot.Stat()
	ri, re := in.Stat()
	ro, oe := out.Stat()
	if be != nil || re != nil || oe != nil || os.SameFile(bi, ri) || os.SameFile(bi, ro) || os.SameFile(ri, ro) {
		return ErrRetirementUnavailable
	}
	root, err := managedHelperRoot(6)
	if err != nil {
		return err
	}
	defer root.Close()
	if boot.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return ErrRetirementUnavailable
	}
	b, err := parseManagedHelperBoot(boot)
	if err != nil {
		return err
	}
	defer clear(b.Key)
	helper, err := managedHelperExecutableDigest()
	if err != nil || helper != b.Helper {
		return ErrRetirementUnavailable
	}
	manifest := ordinaryHelperManifest{}
	profile := ordinaryProfile{owner: b.Owner, manifest: b.Manifest, helper: helper}
	known := false
	for _, r := range b.Routes {
		id := ordinaryService(r.Service)
		manifest.routes = append(manifest.routes, ordinaryAuthorityRoute{route: r.Route, service: id, principal: r.Leaf})
		manifest.frpNames = append(manifest.frpNames, r.Name)
		profile.services = append(profile.services, id)
		known = known || r.Service == b.Retire.Service
	}
	pin, err := manifest.seal()
	if err != nil || pin != b.Manifest || !known {
		return ErrRetirementUnavailable
	}
	routes, err := ordinaryAuthorityRoutesSeal(manifest.routes)
	if err != nil {
		return err
	}
	cert, err := managedHelperSealed("managed-frp-cert", b.Cert)
	if err != nil {
		return err
	}
	defer cert.Close()
	key, err := managedHelperSealed("managed-frp-key", b.Key)
	if err != nil {
		return err
	}
	defer key.Close()
	ca, err := managedHelperSealed("managed-frp-ca", b.CA)
	if err != nil {
		return err
	}
	defer ca.Close()
	cfg := &frpcfg.ServerConfig{BindAddr: "127.0.0.1", ProxyBindAddr: "127.0.0.1", BindPort: b.Port}
	cfg.Auth.Token = b.Token
	cfg.Transport.TLS.Force = true
	cfg.Transport.TLS.CertFile = fmt.Sprintf("/proc/self/fd/%d", cert.Fd())
	cfg.Transport.TLS.KeyFile = fmt.Sprintf("/proc/self/fd/%d", key.Fd())
	cfg.Transport.TLS.TrustedCaFile = fmt.Sprintf("/proc/self/fd/%d", ca.Fd())
	if err := cfg.Complete(); err != nil {
		return err
	}
	live, cancel := context.WithCancel(ctx)
	defer cancel()
	scope := ordinaryScope{owner: b.Owner, boot: b.Boot, uid: os.Geteuid()}
	pins := ordinaryAuthorityPins{scope: scope, installation: b.Installation, manifest: pin, helper: helper, routes: routes}
	manager, err := openOrdinary(live, root, profile, scope)
	if err != nil {
		return err
	}
	// Re-check under the manager lock after opening the actual ledger.
	used, allowed := approvedStartRecord(profile, manager.current, ordinaryService(b.Retire.Service), b.Retire.Request, b.Retire.Version)
	if !allowed {
		_ = manager.close(live)
		return ErrRetirementStale
	}
	bound := make(chan struct{})
	sendBound := func() error {
		notice := managedBoundNotice(scope, b)
		if live.Err() != nil || out.SetWriteDeadline(time.Now().Add(2*time.Second)) != nil {
			return ErrRetirementUnavailable
		}
		if n, e := out.Write(notice[:]); e != nil || n != len(notice) || out.SetWriteDeadline(time.Time{}) != nil {
			return ErrRetirementUnavailable
		}
		close(bound)
		return nil
	}
	actionDone := make(chan error, 1)
	go func() {
		select {
		case <-bound:
		case <-live.Done():
			actionDone <- ErrRetirementUnavailable
			return
		}
		if used {
			_ = out.Close()
			actionDone <- nil
			return
		}
		// Bound the transaction, not the lifetime of an idle listener.
		// Closing in on service shutdown wakes the blocked read below.
		poll := []unix.PollFd{{Fd: 4, Events: unix.POLLIN}}
		for {
			n, err := unix.Poll(poll, 500)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || live.Err() != nil || (n > 0 && poll[0].Revents&unix.POLLIN == 0) {
				actionDone <- ErrRetirementUnavailable
				return
			}
			if n > 0 {
				break
			}
		}
		one, stop := context.WithTimeout(live, 45*time.Second)
		defer stop()
		defer out.Close()
		manager.mu.Lock()
		registered := manager.authority != nil
		manager.mu.Unlock()
		if !registered {
			actionDone <- ErrRetirementUnavailable
			return
		}
		actionDone <- serveOrdinaryRetirePipe(one, manager, scope, ordinaryService(b.Retire.Service), b.Retire.Version, b.Retire.Request, in, out)
	}()
	runErr := runOrdinaryManagedHelper(live, cfg, manager, pins, pins, manifest, sendBound)
	cancel()
	_ = in.Close() // Also wake a reader if startup failed or service ended.
	actionErr := <-actionDone
	shutdownCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	return errors.Join(runErr, actionErr, manager.close(shutdownCtx))
}
