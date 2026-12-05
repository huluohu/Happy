package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/core"
)

type managedFRPLocal struct {
	cancel  context.CancelFunc
	done    chan struct{}
	running atomic.Bool
	status  core.NativeFRPLocalStatus
	err     error
}

func (r *managedFRPLocal) Close() { r.cancel(); <-r.done }
func (r *managedFRPLocal) Status() core.NativeFRPLocalStatus {
	v := r.status
	v.Running = r.running.Load()
	return v
}

func startManagedFRPLocal(parent context.Context, p core.NativeFRPLocalProfile) (*managedFRPLocal, error) {
	return startManagedFRPLocalObserved(parent, p, nil)
}
func startManagedFRPLocalObserved(parent context.Context, p core.NativeFRPLocalProfile, observe func(string, *os.Process)) (*managedFRPLocal, error) {
	args := []string{"--frps-binary=" + p.ServerBinary, "--frps-sha256=" + p.ServerSHA256, "--frpc-binary=" + p.ClientBinary,
		"--frpc-sha256=" + p.ClientSHA256, fmt.Sprintf("--control-port=%d", p.ControlPort), fmt.Sprintf("--relay-port=%d", p.RelayPort),
		fmt.Sprintf("--target-port=%d", p.TargetPort), "--mode=" + p.Mode}
	if p.FastLink {
		args = append(args, "--link-health=fast")
	}
	spec, e := parseFRPLocal(args)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithCancel(parent)
	rt := &managedFRPLocal{cancel: cancel, done: make(chan struct{}), status: core.NativeFRPLocalStatus{
		Enabled: true, Mode: spec.mode, LocalRelay: net.JoinHostPort(frpLocalAddress, strconv.Itoa(spec.relay))}}
	launched := make(chan struct{})
	go func() {
		defer close(rt.done)
		rt.err = serveLocalFRP(ctx, spec, io.Discard, func() {
			rt.running.Store(true)
			close(launched)
		}, observe)
		rt.running.Store(false)
	}()
	limit := time.NewTimer(12 * time.Second)
	defer limit.Stop()
	select {
	case <-launched:
		return rt, nil
	case <-rt.done:
		cancel()
		if rt.err != nil {
			return nil, rt.err
		}
		return nil, errors.New("frp_native_local_stopped")
	case <-limit.C:
		rt.Close()
		return nil, errors.New("frp_native_local_start_timeout")
	case <-parent.Done():
		rt.Close()
		return nil, errors.New("frp_native_local_stopped")
	}
}
