//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/frpingress"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const frpNamedInitCommand = "frp-named-init"
const frpNamedManifest = "frp-named-pair-v1.json"

var frpNamedProfiles = [2]string{"frp-named-relay-a-v1.json", "frp-named-relay-b-v1.json"}

type namedFRPManifest struct {
	Version    int    `json:"version"`
	Generation string `json:"generation"`
	ListenPort uint16 `json:"listenPort"`
	Services   [2]struct {
		ID            string `json:"id"`
		Host          string `json:"host"`
		Port          uint16 `json:"port"`
		ProfileSHA256 string `json:"profileSHA256"`
	} `json:"services"`
}
type namedBootConfig struct {
	Binding          frpingress.PairBinding
	Listener         netip.AddrPort
	ExpectedProfiles [2]string
}

func readNamedFRPManifest(root *os.Root, managementPort int) (*namedBootConfig, error) {
	f, e := root.OpenFile(frpNamedManifest, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, errNamedRelayBinding
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, errNamedRelayBinding
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || meta.Uid != uint32(os.Geteuid()) || meta.Nlink != 1 || st.Size() > 4096 {
		return nil, errNamedRelayBinding
	}
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	var m namedFRPManifest
	if e != nil || len(raw) > 4096 || json.Unmarshal(raw, &m) != nil || m.Version != 1 || !frpLocalDigest.MatchString(m.Generation) || m.ListenPort < 1024 || int(m.ListenPort) == managementPort {
		return nil, errNamedRelayBinding
	}
	out, e := json.Marshal(m)
	if e != nil || !bytes.Equal(out, raw) {
		return nil, errNamedRelayBinding
	}
	local := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	c := &namedBootConfig{Listener: netip.AddrPortFrom(local, m.ListenPort)}
	c.Binding.Generation = sha256.Sum256(append([]byte("happy:frp:named-config:v1\x00"), raw...))
	for i, x := range m.Services {
		if !frpLocalDigest.MatchString(x.ID) || !frpLocalDigest.MatchString(x.ProfileSHA256) || x.Port == m.ListenPort || int(x.Port) == managementPort {
			return nil, errNamedRelayBinding
		}
		_, _ = hex.Decode(c.Binding.Services[i].ID[:], []byte(x.ID))
		c.Binding.Services[i].Route = frpingress.Route{Host: x.Host, Backend: netip.AddrPortFrom(local, x.Port)}
		c.ExpectedProfiles[i] = x.ProfileSHA256
	}
	if _, e := c.Binding.Fingerprint(); e != nil {
		return nil, errNamedRelayBinding
	}
	return c, nil
}

type namedBootWorkers struct {
	root    *os.Root
	cfg     *namedBootConfig
	workers [2]*managedFRPVisitor
}

func (w *namedBootWorkers) close() {
	for _, p := range w.workers {
		if p != nil {
			p.Close()
		}
	}
	_ = w.root.Close()
}
func openNamedBootWorkers(ctx context.Context, data, binary, digest string, managementPort int) (*namedBootWorkers, error) {
	root, e := os.OpenRoot(data)
	if e != nil {
		return nil, e
	}
	cfg, e := readNamedFRPManifest(root, managementPort)
	if e != nil || cfg == nil {
		root.Close()
		return nil, e
	}
	b := &namedBootWorkers{root: root, cfg: cfg}
	good := false
	defer func() {
		if !good {
			b.close()
		}
	}()
	for i, fn := range frpNamedProfiles {
		w, e := openManagedFRPClientRole(ctx, data, binary, digest, "relay", fn, managementPort)
		if e != nil {
			return nil, e
		}
		b.workers[i] = w
		if w.profile == nil {
			return nil, errNamedRelayBinding
		}
		raw, e := json.Marshal(w.profile)
		if e != nil {
			return nil, errNamedRelayBinding
		}
		sum := sha256.Sum256(raw)
		clear(raw)
		if hex.EncodeToString(sum[:]) != cfg.ExpectedProfiles[i] {
			return nil, errNamedRelayBinding
		}
	}
	good = true
	return b, nil
}

// Stopped workers are structurally pinned before Open. A persisted tombstone
// is applied before live validation so expired retired TLS material cannot
// hold the independent surviving worker hostage on boot. Missing/corrupt or
// replaced saved material is still rejected by the exact binding checks.
func (w *namedBootWorkers) validateLivePKI(now time.Time, retired [2]bool) error {
	for i, worker := range w.workers {
		if retired[i] {
			continue
		}
		peer, e := parseFRPPeer(worker.args(*worker.profile, "/not-used"))
		if e != nil {
			return errNamedRelayBinding
		}
		material := visitorMaterial(*worker.profile)
		e = validateFRPPeerMaterial(peer, material, now)
		clearVisitorMaterial(material)
		if e != nil {
			return errNamedRelayBinding
		}
	}
	return nil
}

// The init operation is explicitly offline and cannot repair an existing
// ledger or opt old profiles in. No listener or worker is started.
func runFRPNamedInit(args []string, out io.Writer) error {
	if len(args) != 4 || args[0] != "--data" || args[2] != "--management-port" || !filepath.IsAbs(args[1]) ||
		filepath.Clean(args[1]) != args[1] || args[1] == "/" {
		return errNamedRelayBinding
	}
	port, e := strconv.Atoi(args[3])
	if e != nil || port < 1024 || port > 65535 || strconv.Itoa(port) != args[3] {
		return errNamedRelayBinding
	}
	binary := managedFRPRelayBinary
	digest := managedFRPPackageDigest(binary)
	if digest == "" {
		return errNamedRelayBinding
	}
	lockRoot, e := os.OpenRoot(args[1])
	if e != nil {
		return errNamedRelayBinding
	}
	defer lockRoot.Close()
	lock, e := namedOfflineDirectory(lockRoot)
	if e != nil {
		return errNamedRelayBinding
	}
	defer lock.Close()
	ctx := context.Background()
	w, e := openNamedBootWorkers(ctx, args[1], binary, digest, port)
	if e != nil || w == nil {
		return errNamedRelayBinding
	}
	defer w.close()
	held, e := lock.Stat()
	opened, openErr := w.root.Stat(".")
	if e != nil || openErr != nil || !os.SameFile(held, opened) {
		return errNamedRelayBinding
	}
	if _, e = checkNamedManagedPair(ctx, w.cfg.Binding, w.workers[0], w.workers[1]); e != nil {
		return errNamedRelayBinding
	}
	if e = w.validateLivePKI(time.Now(), [2]bool{}); e != nil {
		return errNamedRelayBinding
	}
	if e = frpingress.Initialize(w.root, w.cfg.Binding); e != nil {
		return errNamedRelayBinding
	}
	_, e = fmt.Fprintln(out, `{"status":"initialized_stopped"}`)
	return e
}

func namedPortsPermit(cfg *namedBootConfig, reserved ...int) bool {
	if cfg == nil {
		return false
	}
	for _, port := range reserved {
		if int(cfg.Listener.Port()) == port || int(cfg.Binding.Services[0].Route.Backend.Port()) == port ||
			int(cfg.Binding.Services[1].Route.Backend.Port()) == port {
			return false
		}
	}
	return true
}

type namedEntry struct {
	pair  *namedManagedFRPRelayPair
	addr  netip.AddrPort
	hosts [2]string
}

func startOptInNamedFRP(ctx context.Context, data, binary, digest string, managementPort int, listen func(string, string) (net.Listener, error), attach func(namedEntry), reserved ...int) func() {
	w, e := openNamedBootWorkers(ctx, data, binary, digest, managementPort)
	if e != nil || w == nil {
		return func() {}
	}
	if !namedPortsPermit(w.cfg, reserved...) {
		w.close()
		return func() {}
	}
	m, e := openNamedManagedFRPRelayPair(ctx, w.root, w.cfg.Binding, w.workers[0], w.workers[1])
	if e != nil {
		w.close()
		return func() {}
	}
	_, _, retired := m.retire.Snapshot()
	if e = w.validateLivePKI(time.Now(), retired); e != nil {
		_ = m.close()
		w.close()
		return func() {}
	}
	ln, e := listen("tcp4", w.cfg.Listener.String())
	if e != nil {
		_ = m.close()
		w.close()
		return func() {}
	}
	accepted, stop := context.WithCancel(ctx)
	listenerStop := context.AfterFunc(accepted, func() { _ = ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Limit handler goroutines before the connection enters the gate.
		var active sync.WaitGroup
		slots := make(chan struct{}, 64)
		defer active.Wait()
		defer stop()
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				active.Add(1)
				go func() { defer active.Done(); defer func() { <-slots }(); m.Serve(accepted, c) }()
			default:
				_ = c.Close()
			}
		}
	}()
	attach(namedEntry{pair: m, addr: w.cfg.Listener, hosts: [2]string{w.cfg.Binding.Services[0].Route.Host, w.cfg.Binding.Services[1].Route.Host}})
	var once sync.Once
	return func() {
		once.Do(func() {
			stop()
			_ = ln.Close()
			listenerStop()
			<-done
			_ = m.close()
			w.close()
		})
	}
}
