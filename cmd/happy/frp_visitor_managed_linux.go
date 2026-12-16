//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"happy.local/happy/internal/server"
)

const managedFRPVisitorFile = "frp-visitor-v1.json"
const managedFRPConnectorFile = "frp-connector-v1.json"
const managedFRPVisitorBinary = "/usr/local/libexec/happy/frpc"
const managedFRPRelayBinary = "/usr/local/libexec/happy/frps"
const managedFRPRelayFile = "frp-relay-v1.json"

type managedFRPVisitor struct {
	mu                              sync.Mutex
	ctx                             context.Context
	root                            *os.Root
	binary, digest, revision, state string
	managementPort                  int
	role, file                      string
	profile                         *server.FRPVisitorProfile
	closeDone                       chan struct{}
	active                          *visitorRun
	reservedNamedPorts              [3]int
	reservedOrdinaryPorts           []int
	http01                          frpHTTP01Port
}

type visitorRun struct {
	id        [32]byte
	cancel    context.CancelFunc
	done      chan struct{}
	readiness string
	observed  time.Time
	stopped   bool
}

type visitorStartWriter struct{ notify func() }

func (w visitorStartWriter) Write(p []byte) (int, error) { w.notify(); return len(p), nil }

func visitorRevision() string {
	var token [16]byte
	rand.Read(token[:])
	return hex.EncodeToString(token[:])
}

// Executable and digest are part of the root-owned installation, never a
// management request, environment override or the writable data volume.
func managedFRPPackageDigest(binary string) string {
	for _, name := range []string{"/usr/local", "/usr/local/libexec", filepath.Dir(binary), binary, binary + ".sha256"} {
		info, e := os.Lstat(name)
		if e != nil || info.Mode().Perm()&0022 != 0 || info.Mode()&os.ModeSymlink != 0 {
			return ""
		}
		meta, ok := info.Sys().(*syscall.Stat_t)
		if !ok || meta.Uid != 0 {
			return ""
		}
		if name == binary || name == binary+".sha256" {
			if !info.Mode().IsRegular() || name == binary+".sha256" && info.Size() > 80 {
				return ""
			}
		} else if !info.IsDir() {
			return ""
		}
	}
	raw, e := os.ReadFile(binary + ".sha256")
	digest := strings.TrimSpace(string(raw))
	if e != nil || !frpLocalDigest.MatchString(digest) {
		return ""
	}
	return digest
}

func configureManagedFRPVisitor(ctx context.Context, h *server.Server, data string, managementPort int, named frpNamedStartupOptions) func() {
	var managed []*managedFRPVisitor
	if digest := managedFRPPackageDigest(managedFRPVisitorBinary); digest != "" {
		if clients, e := openManagedFRPClients(ctx, data, managedFRPVisitorBinary, digest, managementPort); e == nil {
			h.ConfigureFRPVisitor(clients.slot(0))
			h.ConfigureFRPVisitorSecondary(clients.slot(1))
			h.ConfigureFRPConnector(clients.slot(2))
			h.ConfigureFRPConnectorSecondary(clients.slot(3))
			managed = append(managed, clients.workers[:]...)
		}
	}
	stopNamed := func() {}
	if digest := managedFRPPackageDigest(managedFRPRelayBinary); digest != "" {
		if a, b, e := openManagedFRPRelayPair(ctx, data, managedFRPRelayBinary, digest, managementPort); e == nil {
			h.ConfigureFRPRelay(a)
			h.ConfigureFRPRelaySecondary(b)
			managed = append(managed, a.worker, b.worker)
		}
		if named.enabled {
			var reserved = append([]int(nil), named.reserved...)
			for _, m := range managed {
				if m.profile != nil {
					reserved = append(reserved, m.localFRPPort(*m.profile))
				}
			}
			stopNamed = startOptInNamedFRP(ctx, data, managedFRPRelayBinary, digest, managementPort, net.Listen, func(entry namedEntry) {
				for _, m := range managed {
					m.reservedNamedPorts = [3]int{int(entry.addr.Port()), entry.pair.profiles[0].RelayPort, entry.pair.profiles[1].RelayPort}
				}
				h.ConfigureNamedFRP(&namedFRPManagement{entry: entry})
			}, reserved...)
		}
	}
	for _, m := range managed {
		m.http01 = named.http01
		m.reservedOrdinaryPorts = named.ordinary
	}
	return func() {
		stopNamed()
		for _, m := range managed {
			m.Close()
		}
	}
}

func openManagedFRPRelay(ctx context.Context, data, binary, digest string, managementPort int) (*managedFRPVisitor, error) {
	return openManagedFRPClientRole(ctx, data, binary, digest, "relay", managedFRPRelayFile, managementPort)
}

func managedFRPRelayAddresses() []string {
	return discoverManagedFRPRelayAddresses(net.InterfaceAddrs, managedFRPPrimaryLoopback)
}

func discoverManagedFRPRelayAddresses(list func() ([]net.Addr, error), exactLoopback func() bool) []string {
	addrs, err := list()
	if err == nil {
		return privateFRPRelayAddresses(addrs)
	}
	// A confined Linux process may be denied route netlink even though it
	// can bind to its own loopback. Never infer any LAN or wildcard address.
	if (errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)) && exactLoopback() {
		return []string{"127.0.0.1"}
	}
	return nil
}

func managedFRPPrimaryLoopback() bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	flags, err := unix.NewIfreq("lo")
	if err != nil || unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, flags) != nil ||
		flags.Uint16()&(unix.IFF_UP|unix.IFF_LOOPBACK) != unix.IFF_UP|unix.IFF_LOOPBACK {
		return false
	}
	addr, err := unix.NewIfreq("lo")
	if err != nil || unix.IoctlIfreq(fd, unix.SIOCGIFADDR, addr) != nil {
		return false
	}
	ip, err := addr.Inet4Addr()
	return err == nil && net.IP(ip).Equal(net.IPv4(127, 0, 0, 1))
}

func privateFRPRelayAddresses(addrs []net.Addr) []string {
	seen := map[string]bool{}
	names := []string{}
	for _, addr := range addrs {
		prefix, e := netip.ParsePrefix(addr.String())
		if e != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if !ip.Is4() || (!ip.IsPrivate() && !ip.IsLoopback()) || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		names = append(names, ip.String())
	}
	sort.Strings(names)
	return names
}

func managedFRPRelayAddressLocal(raw string) bool {
	for _, local := range managedFRPRelayAddresses() {
		if local == raw {
			return true
		}
	}
	return false
}

func openManagedFRPVisitor(ctx context.Context, data, binary, digest string, managementPort int) (*managedFRPVisitor, error) {
	return openManagedFRPClientRole(ctx, data, binary, digest, "visitor", managedFRPVisitorFile, managementPort)
}

func openManagedFRPConnector(ctx context.Context, data, binary, digest string, managementPort int) (*managedFRPVisitor, error) {
	return openManagedFRPClientRole(ctx, data, binary, digest, "connector", managedFRPConnectorFile, managementPort)
}

func openManagedFRPClientRole(ctx context.Context, data, binary, digest, role, file string, managementPort int) (*managedFRPVisitor, error) {
	root, e := os.OpenRoot(data)
	if e != nil {
		return nil, e
	}
	m := &managedFRPVisitor{ctx: ctx, root: root, binary: binary, digest: digest, managementPort: managementPort, state: "unconfigured", revision: visitorRevision(), role: role, file: file}
	p, e := m.read()
	if e != nil {
		root.Close()
		return nil, e
	}
	if p != nil {
		m.profile = p
		m.state = "stopped"
	}
	return m, nil
}

func visitorMaterial(p server.FRPVisitorProfile) map[string][]byte {
	return map[string][]byte{"ca.pem": []byte(p.CA), "role-cert.pem": []byte(p.Certificate), "role-key.pem": []byte(p.PrivateKey), "token": []byte(p.Token), "visitor-secret": []byte(p.VisitorSecret)}
}

func clearVisitorMaterial(files map[string][]byte) {
	for _, raw := range files {
		clear(raw)
	}
}

func (m *managedFRPVisitor) args(p server.FRPVisitorProfile, credentials string) []string {
	args := []string{"--role=" + m.role, "--mode=stcp", "--binary=" + m.binary, "--sha256=" + m.digest, "--control-ip=" + p.RelayIP,
		"--control-port=" + strconv.Itoa(p.RelayPort), "--credentials=" + credentials}
	switch m.role {
	case "connector":
		return append(args, "--target-port="+strconv.Itoa(p.TargetPort))
	case "relay":
		return args
	default:
		return append(args, "--visitor-port="+strconv.Itoa(p.VisitorPort))
	}
}

func validManagedFRPService(role string, p server.FRPVisitorProfile) bool {
	if role != "relay" {
		return p.SecondServiceName == "" && p.SecondServiceSecret == "" &&
			(p.ServiceName == "" || validFRPServiceName(p.ServiceName))
	}
	if p.ServiceName == "" && p.SecondServiceName == "" && p.SecondServiceSecret == "" {
		return true
	}
	_, ok := frpSharedServiceGrants(p.ServiceName, p.VisitorSecret, p.SecondServiceName, p.SecondServiceSecret, p.Token)
	return ok
}

func (m *managedFRPVisitor) localFRPPort(p server.FRPVisitorProfile) int {
	switch m.role {
	case "relay":
		return p.RelayPort
	case "visitor":
		return p.VisitorPort
	default:
		return 0
	}
}

func (m *managedFRPVisitor) validate(p server.FRPVisitorProfile, checkTime bool) error {
	if p.ProbeSHA256 != "" && (m.role != "visitor" || !frpLocalDigest.MatchString(p.ProbeSHA256)) {
		return errors.New("frp_visitor_invalid")
	}
	if m.role == "visitor" && (p.TargetPort != 0 || p.VisitorPort == m.managementPort) ||
		m.role == "connector" && (p.VisitorPort != 0 || p.TargetPort == m.managementPort) ||
		m.role == "relay" && (p.VisitorPort != 0 || p.TargetPort != 0 || p.RelayPort == m.managementPort) || len(p.CA) > 16<<10 || len(p.Certificate) > 16<<10 || len(p.PrivateKey) > 16<<10 ||
		!frpLocalDigest.MatchString(p.Token) || !frpLocalDigest.MatchString(p.VisitorSecret) || p.Token == p.VisitorSecret || !validManagedFRPService(m.role, p) {
		return errors.New("frp_visitor_invalid")
	}
	peer, e := parseFRPPeer(m.args(p, "/not-used"))
	if e != nil || peer.ip.String() != p.RelayIP || bindNamedFRPClientName(&peer, p.NamedTLSHost) != nil {
		return errors.New("frp_visitor_invalid")
	}
	if checkTime {
		if slices.Contains(m.reservedOrdinaryPorts, m.localFRPPort(p)) ||
			m.role == "connector" && slices.Contains(m.reservedOrdinaryPorts, p.TargetPort) {
			return errors.New("frp_visitor_port_in_use")
		}
		if local := m.localFRPPort(p); local != 0 && (slices.Contains(m.reservedNamedPorts[:], local) || m.http01.conflicts(m.role, p.RelayIP, local)) {
			return errors.New("frp_visitor_port_in_use")
		}
		if m.role == "relay" && !managedFRPRelayAddressLocal(p.RelayIP) {
			return errors.New("frp_visitor_invalid")
		}
		files := visitorMaterial(p)
		defer clearVisitorMaterial(files)
		if validateFRPPeerMaterial(peer, files, time.Now()) != nil {
			return errors.New("frp_visitor_credentials_invalid")
		}
	}
	return nil
}

func (m *managedFRPVisitor) read() (*server.FRPVisitorProfile, error) {
	f, e := m.root.OpenFile(m.file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 64<<10 {
		return nil, errors.New("frp_visitor_storage_failed")
	}
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(meta.Uid) != os.Geteuid() || meta.Nlink != 1 {
		return nil, errors.New("frp_visitor_storage_failed")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 64<<10+1))
	defer clear(raw)
	if e != nil || len(raw) > 64<<10 {
		return nil, errors.New("frp_visitor_storage_failed")
	}
	var p server.FRPVisitorProfile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF || m.validate(p, false) != nil {
		return nil, errors.New("frp_visitor_storage_failed")
	}
	return &p, nil
}

func (m *managedFRPVisitor) persist(p server.FRPVisitorProfile) error {
	raw, e := json.Marshal(p)
	if e != nil {
		return e
	}
	defer clear(raw)
	if len(raw) > 64<<10 {
		return errors.New("frp_visitor_invalid")
	}
	name := ".frp-visitor-" + visitorRevision()
	f, e := m.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer m.root.Remove(name)
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	return m.root.Rename(name, m.file)
}

func (m *managedFRPVisitor) snapshot() server.FRPVisitorView {
	v := server.FRPVisitorView{State: m.state, Revision: m.revision}
	if m.role == "relay" {
		v.BindAddresses = managedFRPRelayAddresses()
		v.BindAddressUnavailable = m.profile != nil && !slices.Contains(v.BindAddresses, m.profile.RelayIP)
		if len(v.BindAddresses) > 16 {
			v.BindAddresses = v.BindAddresses[:16]
		}
	}
	if m.profile != nil {
		v.RelayIP = m.profile.RelayIP
		v.RelayPort = m.profile.RelayPort
		v.VisitorPort = m.profile.VisitorPort
		v.TargetPort = m.profile.TargetPort
		v.ServiceName = m.profile.ServiceName
		v.SecondServiceName = m.profile.SecondServiceName
		v.NamedTLSHost = m.profile.NamedTLSHost
		if m.role == "visitor" {
			v.ProbeSHA256 = m.profile.ProbeSHA256
			v.Readiness = "unverified"
			if m.state == "running" && m.active != nil && m.closeDone == nil && m.ctx.Err() == nil {
				now := time.Now()
				elapsed := now.Sub(m.active.observed)
				if remaining := (3*time.Second - elapsed).Milliseconds(); elapsed >= 0 && remaining > 0 && m.active.readiness != "" {
					v.Readiness, v.ReadinessValidForMS = m.active.readiness, remaining
				}
			}
		}
	}
	return v
}

func (m *managedFRPVisitor) View() server.FRPVisitorView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshot()
}

func (m *managedFRPVisitor) Change(cmd server.FRPVisitorCommand) (server.FRPVisitorView, error) {
	return m.changeOwnedRun(context.Background(), cmd, [32]byte{})
}

func (m *managedFRPVisitor) changeOwnedRun(ctx context.Context, cmd server.FRPVisitorCommand, exactRun [32]byte) (server.FRPVisitorView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	snapshot := m.snapshot
	if exactRun != ([32]byte{}) {
		// Private lifecycle caller neither uses nor needs bind discovery.
		snapshot = func() server.FRPVisitorView { return server.FRPVisitorView{State: m.state, Revision: m.revision} }
		if cmd.Action != "stop" || m.active == nil || m.active.id != exactRun || ctx.Err() != nil {
			return snapshot(), errors.New("frp_visitor_conflict")
		}
	}
	if m.closeDone != nil || m.ctx.Err() != nil {
		return snapshot(), errors.New("frp_visitor_unavailable")
	}
	if !cmd.Confirm || cmd.Revision != m.revision {
		return snapshot(), errors.New("frp_visitor_conflict")
	}
	if cmd.Action != "stop" && m.active != nil {
		return snapshot(), errors.New("frp_visitor_active")
	}
	switch cmd.Action {
	case "save":
		if e := m.validate(cmd.Profile, true); e != nil {
			return snapshot(), e
		}
		if e := m.persist(cmd.Profile); e != nil {
			return snapshot(), errors.New("frp_visitor_storage_failed")
		}
		m.profile = &cmd.Profile
		m.state = "stopped"
	case "clear":
		if e := m.root.Remove(m.file); e != nil && !os.IsNotExist(e) {
			return snapshot(), errors.New("frp_visitor_storage_failed")
		}
		m.profile = nil
		m.state = "unconfigured"
	case "start":
		if m.profile == nil {
			return snapshot(), errors.New("frp_visitor_unconfigured")
		}
		if e := m.validate(*m.profile, true); e != nil {
			return snapshot(), e
		}
		if m.role == "visitor" || m.role == "relay" {
			bind := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.profile.VisitorPort))
			if m.role == "relay" {
				bind = net.JoinHostPort(m.profile.RelayIP, strconv.Itoa(m.profile.RelayPort))
			}
			probe, e := net.Listen("tcp4", bind)
			if e != nil {
				return snapshot(), errors.New("frp_visitor_port_in_use")
			}
			probe.Close()
		}
		if !trustedFRPVisitorBinary(m.binary, m.digest) {
			return snapshot(), errors.New("frp_visitor_unavailable")
		}
		m.start(*m.profile)
	case "stop":
		if m.active == nil || m.state == "stopping" {
			return snapshot(), errors.New("frp_visitor_conflict")
		}
		run := m.active
		m.state = "stopping"
		stopRevision := visitorRevision()
		m.revision = stopRevision
		run.cancel()
		m.mu.Unlock()
		select {
		case <-run.done:
		case <-ctx.Done():
			m.mu.Lock()
			return server.FRPVisitorView{}, errors.New("frp_visitor_stop_unconfirmed")
		}
		m.mu.Lock()
		if !run.stopped || m.active != nil || m.state != "stopped" ||
			m.revision != stopRevision || m.closeDone != nil || m.ctx.Err() != nil {
			return server.FRPVisitorView{}, errors.New("frp_visitor_stop_unconfirmed")
		}
		out := snapshot()
		out.StoppedFromRevision = cmd.Revision
		return out, nil
	default:
		return snapshot(), errors.New("frp_visitor_invalid")
	}
	m.revision = visitorRevision()
	return snapshot(), nil
}

func trustedFRPVisitorBinary(binary, digest string) bool {
	before, e := os.Lstat(binary)
	if e != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || before.Mode().Perm()&0100 == 0 || before.Size() > frpLocalMaxBinary {
		return false
	}
	f, e := os.Open(binary)
	if e != nil {
		return false
	}
	defer f.Close()
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) {
		return false
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, frpLocalMaxBinary+1))
	return e == nil && n == before.Size() && hex.EncodeToString(h.Sum(nil)) == digest
}

func (m *managedFRPVisitor) start(p server.FRPVisitorProfile) {
	ctx, cancel := context.WithCancel(m.ctx)
	run := &visitorRun{cancel: cancel, done: make(chan struct{})}
	rand.Read(run.id[:])
	m.active = run
	m.state = "starting"
	go func() {
		defer close(run.done)
		defer cancel()
		var observe func(context.Context, int)
		if m.role == "visitor" {
			observe = func(ctx context.Context, pid int) {
				state := managedFRPReadiness(ctx, pid, p.VisitorPort, p.ProbeSHA256)
				m.mu.Lock()
				defer m.mu.Unlock()
				if ctx.Err() == nil && m.active == run && m.state == "running" && m.closeDone == nil {
					run.readiness, run.observed = state, time.Now()
				}
			}
		}
		e := m.run(ctx, p, visitorStartWriter{notify: func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.active == run && m.state == "starting" {
				m.state = "running"
			}
		}}, observe)
		m.publishExit(run, e)
	}()
}

// Publish the terminal cause returned by the single child wait owner. A
// cancellation that arrives while this function waits for m.mu is not a cause.
func (m *managedFRPVisitor) publishExit(run *visitorRun, e error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != run {
		return
	}
	m.active = nil
	switch {
	case errors.Is(e, errFRPPeerManagedCanceled):
		run.stopped = true
		m.state = "stopped"
	case errors.Is(e, errFRPPeerMaterialRevoked):
		m.state = "revoked"
	default:
		m.state = "failed"
	}
}

func (m *managedFRPVisitor) run(ctx context.Context, p server.FRPVisitorProfile, w io.Writer, observe func(context.Context, int)) error {
	if ctx.Err() != nil {
		return errFRPPeerManagedCanceled // Explicitly stopped before starting a child.
	}
	dir, e := os.MkdirTemp("", "happy-frp-visitor-input-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	files := visitorMaterial(p)
	defer clearVisitorMaterial(files)
	for n, raw := range files {
		if m.role == "relay" && n == "visitor-secret" {
			continue
		}
		if e = os.WriteFile(filepath.Join(dir, n), raw, 0600); e != nil {
			return e
		}
	}
	if m.role == "relay" && p.ServiceName != "" {
		grants, ok := frpSharedServiceGrants(p.ServiceName, p.VisitorSecret, p.SecondServiceName, p.SecondServiceSecret, p.Token)
		if !ok {
			return errFRPPeerMaterial
		}
		return runFRPPeerLifecycle(ctx, m.args(p, dir), w, m.binary, "", "", grants, nil, true, "")
	}
	if m.role == "relay" {
		return runFRPPeerLifecycle(ctx, m.args(p, dir), w, m.binary, p.VisitorSecret, "", frpNamedGrants{}, nil, true, "")
	}
	return runFRPPeerLifecycle(ctx, m.args(p, dir), w, m.binary, "", p.ServiceName, frpNamedGrants{}, observe, true, p.NamedTLSHost)
}

func (m *managedFRPVisitor) Close() {
	m.mu.Lock()
	if done := m.closeDone; done != nil {
		m.mu.Unlock()
		<-done
		return
	}
	// Publish one completion barrier before releasing the lock. Concurrent
	// callers must not return while the child or profile storage is still open.
	done := make(chan struct{})
	m.closeDone = done
	run := m.active
	if run != nil {
		run.cancel()
	}
	m.mu.Unlock()
	if run != nil {
		<-run.done
	}
	m.root.Close()
	close(done)
}
