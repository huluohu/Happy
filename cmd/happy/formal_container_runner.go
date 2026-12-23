package main

import (
	"context"
	"crypto/tls"
	"errors"
	"happy.local/happy/console"
	"happy.local/happy/internal/server"
	"io/fs"
	"net"
	"net/http"
	"time"
)

// serveFormalContainer is an internal startup runner, not a CLI mode. A future
// production caller must supply net.Listen directly; configuration/HTTP cannot
// select a binder. Tests supply owned loopback listeners, NOT wildcard/Docker
// qualification. The requested bind always comes from the validated profile.
func serveFormalContainer(ctx context.Context, p formalContainerProfile, bind func(string, string) (net.Listener, error), assets fs.FS) error {
	if ctx == nil || bind == nil {
		return errors.New("formal_container_startup_invalid")
	}
	if e := p.validate(); e != nil {
		return e
	}
	if ctx.Err() != nil {
		return errors.New("formal_container_cancelled")
	}
	allow, e := managementNetworkAdmission(p.network)
	if e != nil {
		return errors.New("formal_container_profile_invalid")
	}
	// Reserve the management port before core can restore business listeners.
	listener, e := bind("tcp4", p.bind)
	if e != nil || listener == nil {
		if listener != nil {
			listener.Close()
		}
		return errors.New("formal_container_listener_unavailable")
	}
	defer listener.Close()
	if ctx.Err() != nil {
		return errors.New("formal_container_cancelled")
	}
	handle, e := openFormalContainerProfile(p)
	if e != nil {
		return e
	}
	defer handle.Close()
	if ctx.Err() != nil {
		return errors.New("formal_container_cancelled")
	}
	guarded := &managementListener{Listener: listener, allow: allow}
	tlsListener := tls.NewListener(guarded, handle.tls.TLSConfig())
	handler, e := server.NewWithOrigin(handle.gateway, p.origin, assets)
	if e != nil {
		return errors.New("formal_container_server_unavailable")
	}
	consoleDist, e := console.Dist()
	if e != nil {
		return errors.New("formal_container_server_unavailable")
	}
	if e = handler.MountConsole(consoleDist); e != nil {
		return errors.New("formal_container_server_unavailable")
	}
	handler.ConfigureMCPNativeLocal(false)
	httpServer := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	// The Serve error path also joins this waiter. No goroutine remains blocked
	// forever on an uncancelled caller context after listener/Serve failure.
	stopWaiter := make(chan struct{})
	shutdownDone := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err := httpServer.Shutdown(shutdown)
			cancel()
			if err != nil {
				httpServer.Close()
			}
			shutdownDone <- err
		case <-stopWaiter:
			shutdownDone <- nil
		}
	}()
	serveErr := httpServer.Serve(tlsListener)
	close(stopWaiter)
	drain, cancelDrain := context.WithTimeout(context.Background(), 3*time.Second)
	drainErr := handler.DrainStorageSchedules(drain)
	cancelDrain()
	shutdownErr := <-shutdownDone
	// Unexpected Serve errors may leave active connections; close them before
	// Gateway/TLS custody is released. Shutdown timeout is never called graceful.
	httpServer.Close()
	if drainErr != nil {
		return errors.New("formal_container_storage_schedule_shutdown_incomplete")
	}
	if shutdownErr != nil {
		return errors.New("formal_container_shutdown_incomplete")
	}
	if errors.Is(serveErr, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return errors.New("formal_container_serve_unavailable")
}
