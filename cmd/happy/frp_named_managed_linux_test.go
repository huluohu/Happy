//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func namedManagedFixtureProfile(t *testing.T, name string, port int, keyByte, secretByte string) *server.FRPVisitorProfile {
	t.Helper()
	return namedManagedFixtureProfileAt(t, name, port, keyByte, secretByte, time.Now())
}
func namedManagedFixtureProfileAt(t *testing.T, name string, port int, keyByte, secretByte string, now time.Time) *server.FRPVisitorProfile {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caRaw, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	srvPub, srvKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca, srvPub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert := func(raw []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	pk, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatal(err)
	}
	return &server.FRPVisitorProfile{RelayIP: "127.0.0.1", RelayPort: port, CA: cert(caRaw), Certificate: cert(raw), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})), Token: strings.Repeat(keyByte, 64), VisitorSecret: strings.Repeat(secretByte, 64)}
}
func TestNamedManagedFRPPairJoinsExactWorkerAndRereadsRetirement(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	binding := frpingress.PairBinding{Generation: [32]byte{1}, Services: [2]frpingress.ServiceBinding{
		{ID: [32]byte{2}, Route: frpingress.Route{Host: "a.frp.test", Backend: netip.MustParseAddrPort("127.0.0.1:17451")}},
		{ID: [32]byte{3}, Route: frpingress.Route{Host: "b.frp.test", Backend: netip.MustParseAddrPort("127.0.0.1:17452")}},
	}}
	aCtx, aCancel := context.WithCancel(t.Context())
	defer aCancel()
	bCtx, bCancel := context.WithCancel(t.Context())
	defer bCancel()
	aRun := &visitorRun{id: [32]byte{4}, done: make(chan struct{}), cancel: aCancel}
	bRun := &visitorRun{id: [32]byte{5}, done: make(chan struct{}), cancel: bCancel}
	a := &managedFRPVisitor{ctx: t.Context(), role: "relay", profile: namedManagedFixtureProfile(t, "a.frp.test", 17451, "a", "b"), state: "running", revision: "rev-a", active: aRun}
	b := &managedFRPVisitor{ctx: t.Context(), role: "relay", profile: namedManagedFixtureProfile(t, "b.frp.test", 17452, "c", "d"), state: "running", revision: "rev-b", active: bRun}
	if err := frpingress.Initialize(root, binding); err != nil {
		t.Fatal(err)
	}
	badCA := b.profile.CA
	b.profile.CA = a.profile.CA
	if wrong, e := openNamedManagedFRPRelayPair(t.Context(), root, binding, a, b); wrong != nil || e == nil {
		t.Fatal("shared trust root accepted")
	}
	b.profile.CA = badCA
	m, err := openNamedManagedFRPRelayPair(t.Context(), root, binding, a, b)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if err := m.StopExactNamed(t.Context(), frpingress.Primary, [32]byte{9}); err == nil || aCtx.Err() != nil {
		t.Fatal("replacement/wrong worker canceled")
	}
	go func() { <-aCtx.Done(); a.publishExit(aRun, errFRPPeerManagedCanceled); close(aRun.done) }()
	before, err := m.ObserveNamed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	api := &namedFRPManagement{entry: namedEntry{pair: m, addr: netip.MustParseAddrPort("127.0.0.1:17450"), listener: t.Context()}}
	owner := [2]string{"owner", "session"}
	live := func() bool { return true }
	startView := api.ViewNamed()
	if startView.Port != 17450 || startView.Version != 1 || startView.Services[0].Host != "a.frp.test" || before.Runs[1] != bRun.id {
		t.Fatal("wrong scoped view")
	}
	// A restarted with another local profile must not be advertised as
	// the running instance carrying the originally reviewed DNS name.
	pinned := a.profile
	a.mu.Lock()
	a.profile = namedManagedFixtureProfile(t, "replacement.frp.test", 17451, "e", "f")
	a.mu.Unlock()
	if view := api.ViewNamed(); view.Services[0].Host != "a.frp.test" || view.Services[0].State != "unavailable" ||
		view.Services[0].Revision != "" || view.Services[1] != startView.Services[1] {
		t.Fatalf("readback falsely attributed replacement profile to pinned route: %+v", view)
	}
	previewRequest := server.NamedFRPControlRequest{Action: "preview-retirement", Slot: "a", Version: 1}
	if got := api.ControlNamed(t.Context(), owner, previewRequest, live); got.Status != "refused" {
		t.Fatalf("unexpected preview of the replacement profile: %+v", got)
	}
	a.mu.Lock()
	a.profile = pinned
	a.mu.Unlock()
	review := api.ControlNamed(t.Context(), owner, previewRequest, live)
	if review.Status != "preview" || review.Preview == "" || review.Host != "a.frp.test" || review.OtherHost != "b.frp.test" {
		t.Fatalf("invalid preview %+v", review)
	}
	control := server.NamedFRPControlRequest{Action: "retire", Slot: "a", Preview: review.Preview, Confirm: true}
	if got := api.ControlNamed(t.Context(), [2]string{"owner", "other"}, control, live); got.Status != "refused" || aCtx.Err() != nil {
		t.Fatal("cross-session preview accepted")
	}
	// Close a second management fixture's listener in the last authority
	// callback, after its scoped preview was minted but before publication.
	// B's original worker must not be canceled, and the durable record must
	// remain byte-for-byte identical.
	listener, listenerCancel := context.WithCancel(t.Context())
	defer listenerCancel()
	closing := &namedFRPManagement{entry: namedEntry{pair: m, addr: api.entry.addr, listener: listener}}
	closingPreview := closing.ControlNamed(t.Context(), owner, previewRequest, live)
	if closingPreview.Status != "preview" || closingPreview.Preview == "" {
		t.Fatalf("closing fixture could not preview: %+v", closingPreview)
	}
	const ledger = "frp-named-pair-retirement-v1.json"
	beforeClose, err := root.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	closedRequest := control
	closedRequest.Preview = closingPreview.Preview
	authorityCalls := 0
	if refused := closing.ControlNamed(t.Context(), owner, closedRequest, func() bool {
		authorityCalls++
		if authorityCalls == 3 {
			listenerCancel()
		}
		return true
	}); refused.Status != "refused" || authorityCalls != 3 {
		t.Fatalf("listener loss during confirmation was not refused: %+v (%d)", refused, authorityCalls)
	}
	afterClose, err := root.ReadFile(ledger)
	_, v0, retired0 := m.retire.Snapshot()
	unchanged, observeErr := m.ObserveNamed(t.Context())
	if err != nil || string(afterClose) != string(beforeClose) || v0 != 1 ||
		retired0 != ([2]bool{}) || observeErr != nil || unchanged.Runs != before.Runs ||
		aCtx.Err() != nil || bCtx.Err() != nil {
		t.Fatalf("failed listener confirmation changed durable or worker state: %d %+v %+v %v", v0, retired0, unchanged, err)
	}
	if got := closing.ControlNamed(t.Context(), owner, closedRequest, live); got.Status != "refused" {
		t.Fatal("closed listener preview was replayable")
	}
	wrong := control
	wrong.Slot = "b"
	if got := api.ControlNamed(t.Context(), owner, wrong, live); got.Status != "refused" || bCtx.Err() != nil {
		t.Fatal("cross-slot preview accepted")
	}
	got := api.ControlNamed(t.Context(), owner, control, live)
	if got.Status != "retired" || !got.Durable || !got.Drained || !got.WorkerStopped || !got.SameSiblingObserved || bCtx.Err() != nil {
		t.Fatalf("expected exact A only: %+v", got)
	}
	if got := api.ControlNamed(t.Context(), owner, control, live); got.Status != "refused" {
		t.Fatal("preview replay accepted")
	}
	if after, e := m.ObserveNamed(t.Context()); e != nil || after.Runs[0] != ([32]byte{}) || after.Runs[1] != bRun.id {
		t.Fatalf("worker identities %+v %v", after, e)
	}
	if err := m.close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openNamedManagedFRPRelayPair(t.Context(), root, binding, a, b)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	if _, err := reopened.start(t.Context(), frpingress.Primary, 2, "ignored"); err == nil {
		t.Fatal("boot allowed retired A")
	}
	if _, version, retired := reopened.retire.Snapshot(); version != 2 || retired != ([2]bool{true, false}) || bCtx.Err() != nil {
		t.Fatalf("boot state %d %+v", version, retired)
	}
}

type namedFixtureListener struct {
	done     chan struct{}
	once     sync.Once
	incoming net.Conn
	accepted chan struct{}
}

func (l *namedFixtureListener) Accept() (net.Conn, error) {
	if l.incoming != nil {
		c := l.incoming
		l.incoming = nil
		close(l.accepted)
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *namedFixtureListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *namedFixtureListener) Addr() net.Addr { return nil }
func TestNamedFRPBootOnlyBindsOwnedExactListenerAfterLedger(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var manifest namedFRPManifest
	manifest.Version = 1
	manifest.Generation = strings.Repeat("f", 64)
	manifest.ListenPort = 17450
	for i, n := range []string{"a.frp.test", "b.frp.test"} {
		cfg := namedManagedFixtureProfile(t, n, 17451+i, []string{"a", "c"}[i], []string{"b", "d"}[i])
		raw, e := json.Marshal(cfg)
		if e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(raw)
		manifest.Services[i].ID = strings.Repeat([]string{"1", "2"}[i], 64)
		manifest.Services[i].Host = n
		manifest.Services[i].Port = uint16(17451 + i)
		manifest.Services[i].ProfileSHA256 = hex.EncodeToString(sum[:])
		if e := root.WriteFile(frpNamedProfiles[i], raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	raw, e := json.Marshal(manifest)
	if e != nil {
		t.Fatal(e)
	}
	write := func(raw []byte) {
		if e := root.WriteFile(frpNamedManifest, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	binds, attached := 0, 0
	var bound *namedFixtureListener
	var ownerControl *namedFRPManagement
	inside, outside := net.Pipe()
	defer outside.Close()
	defer inside.Close()
	accepted := make(chan struct{})
	bind := func(network, addr string) (net.Listener, error) {
		if network != "tcp4" || addr != "127.0.0.1:17450" {
			t.Fatalf("unexpected listen %q %q", network, addr)
		}
		binds++
		bound = &namedFixtureListener{done: make(chan struct{}), incoming: inside, accepted: accepted}
		return bound, nil
	}
	attach := func(entry namedEntry) {
		attached++
		ownerControl = &namedFRPManagement{entry: entry}
		view := ownerControl.ViewNamed()
		if view.Port != 17450 || view.Version != 1 || view.Services[0].State != "stopped" || view.Services[1].State != "stopped" {
			t.Fatalf("unreviewed startup %+v", view)
		}
	}
	enable := func(reserved ...int) func() {
		return startOptInNamedFRP(t.Context(), dir, "/unused/frps", strings.Repeat("a", 64), 16666, bind, attach, reserved...)
	}
	enable()()
	write(raw)
	enable()()
	if binds != 0 || attached != 0 {
		t.Fatal("missing config/ledger caused bind")
	}
	cfg, e := readNamedFRPManifest(root, 16666)
	if e != nil || cfg == nil {
		t.Fatal(e)
	}
	if e := frpingress.Initialize(root, cfg.Binding); e != nil {
		t.Fatal(e)
	}
	for _, port := range []int{17450, 17451, 17452} {
		enable(port)()
	}
	if binds != 0 || attached != 0 {
		t.Fatal("reserved existing port admitted")
	}
	stop := enable(18000)
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("mock ingress did not accept")
	}
	// Model a failed shared listener independently of process shutdown.
	if e := bound.Close(); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for {
		view := ownerControl.ViewNamed()
		if view.Services[0].State == "unavailable" && view.Services[1].State == "unavailable" {
			if view.Version != 1 || view.Services[0].Revision != "" || view.Services[1].Revision != "" {
				t.Fatalf("listener loss modified durable retirement or retained active authority: %+v", view)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("closed shared listener still offered live worker controls: %+v", view)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, request := range []server.NamedFRPControlRequest{
		{Action: "start", Slot: "a", Confirm: true, Version: 1, Revision: "stopped"},
		{Action: "preview-retirement", Slot: "b", Version: 1},
	} {
		result := ownerControl.ControlNamed(t.Context(), [2]string{"owner", "session"}, request, func() bool {
			t.Fatal("closed listener consulted owner mutation authority")
			return true
		})
		if result.Status != "refused" {
			t.Fatalf("closed listener accepted a new owner action: %+v", result)
		}
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("named listener shutdown hung on pre-TLS socket")
	}
	_ = outside.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := outside.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("accepted side not closed: %v", err)
	}
	if binds != 1 || attached != 1 {
		t.Fatalf("opt in was not wired %d %d", binds, attached)
	}
	changed := manifest
	changed.Generation = strings.Repeat("9", 64)
	replacement, _ := json.Marshal(changed)
	write(replacement)
	enable()()
	write(append(raw, '\n'))
	enable()()
	if binds != 1 || attached != 1 {
		t.Fatal("replaced/noncanonical manifest reopened the listener")
	}
}

func TestNamedFRPBootValidatesOnlyLiveCredentialsAfterRetirement(t *testing.T) {
	for _, expired := range []frpingress.Slot{frpingress.Primary, frpingress.Secondary} {
		t.Run([]string{"retired-A-expired", "active-B-expired"}[expired], func(t *testing.T) {
			dir := t.TempDir()
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			var manifest namedFRPManifest
			manifest.Version = 1
			manifest.Generation = strings.Repeat("f", 64)
			manifest.ListenPort = 17580
			epoch := time.Now()
			for i, name := range []string{"a.frp.test", "b.frp.test"} {
				when := epoch
				if frpingress.Slot(i) == expired {
					when = when.Add(-2 * time.Hour)
				}
				p := namedManagedFixtureProfileAt(t, name, 17581+i, []string{"a", "c"}[i], []string{"b", "d"}[i], when)
				raw, e := json.Marshal(p)
				if e != nil {
					t.Fatal(e)
				}
				h := sha256.Sum256(raw)
				manifest.Services[i].ID = strings.Repeat([]string{"1", "2"}[i], 64)
				manifest.Services[i].Host = name
				manifest.Services[i].Port = uint16(p.RelayPort)
				manifest.Services[i].ProfileSHA256 = hex.EncodeToString(h[:])
				if e = root.WriteFile(frpNamedProfiles[i], raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			raw, e := json.Marshal(manifest)
			if e != nil {
				t.Fatal(e)
			}
			if e = root.WriteFile(frpNamedManifest, raw, 0600); e != nil {
				t.Fatal(e)
			}
			cfg, e := readNamedFRPManifest(root, 16666)
			if e != nil || cfg == nil {
				t.Fatal(e)
			}
			if e = frpingress.Initialize(root, cfg.Binding); e != nil {
				t.Fatal(e)
			}
			ctx := t.Context()
			digest := strings.Repeat("a", 64)
			binds, attached := 0, 0
			var actual namedEntry
			listen := func(network, host string) (net.Listener, error) {
				if network != "tcp4" || host != "127.0.0.1:17580" {
					t.Fatalf("unexpected listener %s %s", network, host)
				}
				binds++
				return &namedFixtureListener{done: make(chan struct{})}, nil
			}
			attach := func(entry namedEntry) { attached++; actual = entry }
			start := func() func() { return startOptInNamedFRP(ctx, dir, "/unused/frps", digest, 16666, listen, attach) }
			start()()
			if binds != 0 || attached != 0 {
				t.Fatal("expired unretired credential opened ingress")
			}

			// Establish only lifecycle state in process; no child, bind or
			// descriptor is simulated as actually engaged in network I/O.
			var ws [2]*managedFRPVisitor
			var canceled [2]context.Context
			var cancel [2]context.CancelFunc
			for i := range ws {
				ws[i], e = openManagedFRPClientRole(ctx, dir, "/unused/frps", digest, "relay", frpNamedProfiles[i], 16666)
				if e != nil {
					t.Fatal(e)
				}
				defer ws[i].Close()
				when := epoch
				if frpingress.Slot(i) == expired {
					when = when.Add(-2 * time.Hour)
				}
				peer, e := parseFRPPeer(ws[i].args(*ws[i].profile, "/not-used"))
				if e != nil {
					t.Fatal(e)
				}
				material := visitorMaterial(*ws[i].profile)
				e = validateFRPPeerMaterial(peer, material, when)
				clearVisitorMaterial(material)
				if e != nil {
					t.Fatal("fixture credential was never valid", e)
				}
			}
			pair, e := openNamedManagedFRPRelayPair(ctx, root, cfg.Binding, ws[0], ws[1])
			if e != nil {
				t.Fatal(e)
			}
			defer pair.close()
			for i, w := range ws {
				canceled[i], cancel[i] = context.WithCancel(ctx)
				run := &visitorRun{id: [32]byte{byte(i + 1)}, done: make(chan struct{}), cancel: cancel[i]}
				w.mu.Lock()
				w.state, w.active = "running", run
				w.mu.Unlock()
				go func(w *managedFRPVisitor, r *visitorRun, wait context.Context) {
					<-wait.Done()
					w.publishExit(r, errFRPPeerManagedCanceled)
					close(r.done)
				}(w, run, canceled[i])
			}
			proof, e := pair.ObserveNamed(ctx)
			if e != nil {
				t.Fatal(e)
			}
			got, e := pair.Retire(ctx, frpingress.RetirementReview{Slot: frpingress.Primary, Binding: proof.Binding, Version: 1, Run: proof.Runs[0], SiblingRun: proof.Runs[1]})
			if e != nil || !got.Durable || !got.WorkerStopped || canceled[1].Err() != nil {
				t.Fatalf("failed to retire only A: %+v %v", got, e)
			}
			if e = pair.close(); e != nil {
				t.Fatal(e)
			}
			cancel[1]() // deliberate full process shutdown, not A retirement
			ws[1].Close()
			stop := start()
			defer stop()
			if expired == frpingress.Secondary {
				if binds != 0 || attached != 0 {
					t.Fatal("an invalid surviving worker was exposed")
				}
				return
			}
			if binds != 1 || attached != 1 {
				t.Fatal("expired retired A blocked healthy B at reboot")
			}
			v := (&namedFRPManagement{entry: actual}).ViewNamed()
			if v.Version != 2 || v.Services[0].State != "retired" || v.Services[1].State != "stopped" {
				t.Fatalf("wrong restart authority: %+v", v)
			}
			if _, e = actual.pair.start(ctx, frpingress.Primary, 2, "refused"); e == nil {
				t.Fatal("retired A was allowed to start")
			}
		})
	}
}
