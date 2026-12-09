//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"happy.local/happy/internal/managementorigin"
)

const receiverIndex = "selection.json"

type managedReceiverDisk struct {
	Revision uint64 `json:"revision"`
	ID       string `json:"id"`
	Revoked  bool   `json:"revoked"`
	Epoch    string `json:"epoch"`
}

type managedReceiverPlan struct {
	token   string
	owner   *principalAuthority
	until   time.Time
	profile handoffProfile
	ca      string
}

type managedReceiverProcess struct {
	stop context.CancelFunc
	done chan struct{}
}

type managedTLSReceiver struct {
	m         *ManagementTLS
	dir       string
	root      *os.Root
	state     managedReceiverDisk
	plan      *managedReceiverPlan
	process   *managedReceiverProcess
	uncertain bool
	epoch     string
	network   netip.Prefix
	frontend  *nativeSharedTLS
}

// Startup custody and the protected management endpoint come from the native
// running process, never a path or an origin supplied by the browser.
func (g *Gateway) ConfigureManagedTLSReceiver(data string, m *ManagementTLS) {
	g.configureManagedTLSReceiver(data, m, netip.Prefix{})
}

func (g *Gateway) ConfigureManagedContainerTLSReceiver(data string, m *ManagementTLS, cidr string) {
	network, ok := PrivateNetworkPrefix(cidr)
	if ok {
		g.configureManagedTLSReceiver(data, m, network)
	}
}

func (g *Gateway) configureManagedTLSReceiver(data string, m *ManagementTLS, network netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.openManagedTLSReceiverLocked(data, m, network, nil)
}

func (g *Gateway) configureComposeFrontendReceiverLocked(data string, m *ManagementTLS, frontend *nativeSharedTLS) {
	g.openManagedTLSReceiverLocked(data, m, g.managementNetwork, frontend)
}

func (g *Gateway) openManagedTLSReceiverLocked(data string, m *ManagementTLS, network netip.Prefix, frontend *nativeSharedTLS) {
	if m == nil || m.source == "" {
		return
	}
	full, err := filepath.Abs(data)
	if err != nil || frontend == nil && network.IsValid() && m.source != filepath.Join(full, "management-tls.json") {
		return
	}
	parent, err := openLocalPrivateInputRoot(full)
	if err != nil {
		return
	}
	defer parent.Close()
	name := "tls-peer-receiver"
	receiver := &g.managedTLSReceiver
	if frontend != nil {
		name = "tls-peer-frontend-receiver"
		receiver = &g.managedFrontendTLSReceiver
	}
	if err := parent.Mkdir(name, 0700); err == nil {
		if err := syncOwnedDNSDir(parent); err != nil {
			return
		}
	} else if !errors.Is(err, os.ErrExist) {
		return
	}
	dir := filepath.Join(full, name)
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return
	}
	if g.closed || *receiver != nil || g.state.Identity == nil || g.state.WriteBlocked ||
		network.IsValid() && (network != g.managementNetwork || g.privateNetworkBlocked || filepath.Dir(g.path) != full) {
		root.Close()
		return
	}
	c := &managedTLSReceiver{m: m, dir: dir, root: root, epoch: g.state.Identity.Epoch(), network: network, frontend: frontend}
	*receiver = c
	raw, err := localRead(root, receiverIndex, 2048)
	if err != nil {
		c.uncertain = true
		return
	}
	if raw == nil {
		return
	}
	defer clear(raw)
	keys := map[string]bool{"revision": true, "id": true, "revoked": true, "epoch": true}
	if strictObject(raw, keys, &c.state) != nil || c.state.Revision == 0 || c.state.Revision > pairRenewalMaxRevision || !frontendHex(c.state.ID, 24) || c.state.Epoch != c.epoch {
		c.uncertain = true
		return
	}
	if c.state.Revoked {
		return
	}
	s, l, err := c.listener(c.state.ID)
	if err != nil {
		// Leave custody/readout available so an unavailable or expired pair
		// can still be withdrawn explicitly without affecting local TLS.
		return
	}
	c.start(s, l)
}

func (g *Gateway) closeManagedTLSReceiverLocked() {
	for _, c := range []*managedTLSReceiver{g.managedFrontendTLSReceiver, g.managedTLSReceiver} {
		if c != nil {
			c.stop()
			c.root.Close()
		}
	}
}

func (c *managedTLSReceiver) stop() {
	if p := c.process; p != nil {
		p.stop()
		<-p.done
		c.process = nil
	}
}

func (c *managedTLSReceiver) start(s *handoffScope, l net.Listener) {
	expires, _ := time.Parse(time.RFC3339, s.cfg.Expires)
	parent := context.Background()
	if c.frontend != nil {
		parent = c.frontend.ctx
	}
	ctx, abort := context.WithDeadline(parent, expires)
	p := &managedReceiverProcess{abort, make(chan struct{})}
	c.process = p
	go func() {
		defer close(p.done)
		defer s.guard.Close()
		defer l.Close()
		_ = s.serveHandoffListener(ctx, l, true)
	}()
}

func (c *managedTLSReceiver) listener(id string) (*handoffScope, net.Listener, error) {
	s, err := openHandoff(filepath.Join(c.dir, id, "profile.json"), true)
	if err != nil {
		return nil, nil, err
	}
	if s.cfg.Version != 3 || s.cfg.SiteOrigin != c.m.origin || s.cfg.SiteInput != c.m.source || !s.grantCurrent() || !c.bindAllowed(s.cfg.Bind) {
		s.guard.Close()
		return nil, nil, fail("tls_handoff_configuration")
	}
	l, err := net.Listen("tcp4", s.cfg.Bind)
	if err != nil {
		s.guard.Close()
		return nil, nil, fail("tls_handoff_listen")
	}
	if c.network.IsValid() {
		s.activatePublic = c.activatePublic
		if c.frontend != nil {
			s.confirmPublic = c.confirm
		}
		l = &managedReceiverListener{Listener: l, network: c.network}
	}
	return s, l, nil
}

func (c *managedTLSReceiver) bindAllowed(bind string) bool {
	if !handoffBind(bind) {
		return false
	}
	addr, err := netip.ParseAddrPort(bind)
	if c.frontend != nil && (err != nil || !c.network.Contains(addr.Addr()) || c.frontend.ctx.Err() != nil) {
		return false
	}
	return err == nil && (!c.network.IsValid() || addr.Addr() == netip.MustParseAddr("127.0.0.1") || c.network.Contains(addr.Addr()))
}

// A paired-site receipt proves both approved SNI names on the local listener.
func (c *managedTLSReceiver) confirm(ctx context.Context, digest string) error {
	if c.frontend != nil && c.frontend.ctx.Err() != nil {
		return fail("tls_handoff_configuration")
	}
	if err := ConfirmLoopbackManagementTLS(ctx, c.m.origin, c.m.source, digest); err != nil || c.frontend == nil {
		return err
	}
	_, port, _ := net.SplitHostPort(c.frontend.listen)
	child, want, err := tlsConfirmInputs(ctx, "https://"+net.JoinHostPort(c.frontend.pairChild, port), c.m.source, digest)
	if err != nil {
		return err
	}
	// The ordinary management parser intentionally requires an exact SAN.
	// The paired site uses an exact apex plus a wildcard for its one named
	// child; use the pinned apex material to confirm that child on the wire.
	raw, err := readLocalPrivateInput(c.m.source, handoffLimit)
	defer clear(raw)
	if err != nil {
		return fail("tls_confirm_input")
	}
	_, key, chain, err := managementTLSMaterial(raw, c.frontend.pairApex)
	clear(key)
	if err != nil || len(chain) < 2 || handoffCertSum(chain[0].Raw) != digest {
		return fail("tls_confirm_input")
	}
	return confirmLoopbackManagementLeaf(ctx, child, chain[len(chain)-1], want)
}

// The receiver calls this only after a scoped, mTLS-authorized public chain
// has been durably staged. The signer consumes exactly that reviewed leaf.
func (c *managedTLSReceiver) activatePublic(digest string) error {
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != 32 {
		return fail("tls_handoff_configuration")
	}
	expected := [32]byte(raw)
	_, err = c.m.reload(&expected)
	return err
}

type managedReceiverListener struct {
	net.Listener
	network netip.Prefix
}

func (l *managedReceiverListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if managedReceiverSocketAllowed(l.network, conn.LocalAddr().String(), conn.RemoteAddr().String()) {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func managedReceiverSocketAllowed(network netip.Prefix, local, remote string) bool {
	a, ae := netip.ParseAddrPort(local)
	b, be := netip.ParseAddrPort(remote)
	loopback := netip.MustParseAddr("127.0.0.1")
	return ae == nil && be == nil && (a.Addr() == loopback && b.Addr() == loopback ||
		network.Contains(a.Addr()) && network.Contains(b.Addr()))
}

func (c *managedTLSReceiver) status() ManagedTLSReceiverStatus {
	out := ManagedTLSReceiverStatus{Phase: "idle", Revision: c.state.Revision, Service: c.m.origin}
	if c.uncertain {
		out.Phase = "unavailable"
		return out
	}
	if c.state.ID == "" {
		return out
	}
	if c.state.Revoked {
		out.Phase = "revoked"
		return out
	}
	out.Phase = "unavailable"
	// Read only public status fields here, including when the identity has expired.
	raw, err := readLocalPrivateInput(filepath.Join(c.dir, c.state.ID, "profile.json"), 16<<10)
	defer clear(raw)
	var cfg handoffProfile
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.SiteOrigin != c.m.origin ||
		cfg.SiteInput != c.m.source || cfg.Version != 3 || !handoffBind(cfg.Bind) ||
		cfg.Endpoint != "https://"+cfg.Bind || !frontendHex(cfg.PeerFingerprint, 32) || !frontendHex(cfg.Previous, 32) {
		return out
	}
	expires, err := time.Parse(time.RFC3339, cfg.Expires)
	if err != nil {
		return out
	}
	out.Endpoint, out.SenderFingerprint, out.PreviousLeaf, out.Expires = cfg.Endpoint, cfg.PeerFingerprint, cfg.Previous, cfg.Expires
	if !time.Now().Before(expires) {
		out.Phase = "expired"
	} else if c.process != nil {
		select {
		case <-c.process.done:
		default:
			out.Phase = "listening"
		}
	}
	return out
}

func (g *Gateway) ReadManagedTLSReceiver(p Principal) (ManagedTLSReceiverStatus, error) {
	return g.ReadManagedTLSReceiverTarget(p, false)
}

func (g *Gateway) ReadManagedTLSReceiverTarget(p Principal, frontend bool) (ManagedTLSReceiverStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.frontendTLSOwnerLocked(p); err != nil {
		return ManagedTLSReceiverStatus{}, err
	}
	c := g.managedTLSReceiver
	if frontend {
		c = g.managedFrontendTLSReceiver
	}
	if c != nil && c.epoch == g.state.Identity.Epoch() {
		return c.status(), nil
	}
	return ManagedTLSReceiverStatus{Phase: "unsupported"}, nil
}

func (g *Gateway) ManageTLSReceiver(ctx context.Context, p Principal, in ManagedTLSReceiverRequest) (ManagedTLSReceiverReply, error) {
	return g.ManageTLSReceiverTarget(ctx, p, in, false)
}
func (g *Gateway) ManageTLSReceiverTarget(ctx context.Context, p Principal, in ManagedTLSReceiverRequest, frontend bool) (ManagedTLSReceiverReply, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out ManagedTLSReceiverReply
	if err := g.frontendTLSOwnerLocked(p); err != nil {
		return out, err
	}
	c := g.managedTLSReceiver
	if frontend {
		c = g.managedFrontendTLSReceiver
	}
	if g.closed || c == nil || c.uncertain || c.epoch != g.state.Identity.Epoch() || ctx == nil || ctx.Err() != nil {
		return out, fail("recovery_required")
	}
	if in.Revision == nil || *in.Revision != c.state.Revision || *in.Revision >= pairRenewalMaxRevision {
		return out, fail("config_conflict")
	}
	completeInput := in.Endpoint != "" || in.Label != "" || in.SenderCA != "" || in.SenderCertificate != ""
	switch in.Action {
	case "preview":
		if in.Confirm || in.Review != "" || !completeInput || c.state.ID != "" && !c.state.Revoked {
			return out, fail("config_conflict")
		}
		plan, err := c.preview(ctx, p, in)
		if err != nil {
			return out, err
		}
		c.plan = plan
		q := plan.profile
		out.Status = ManagedTLSReceiverStatus{"review", c.state.Revision, q.SiteOrigin, q.Endpoint, q.PeerFingerprint, q.Previous, q.Expires}
		out.Review = plan.token
	case "enable":
		if !in.Confirm || completeInput || c.plan == nil || c.plan.owner != p.authority || c.plan.token != in.Review || !time.Now().Before(c.plan.until) || c.state.ID != "" && !c.state.Revoked {
			return out, fail("confirmation_required")
		}
		plan := c.plan
		c.plan = nil
		if c.confirm(ctx, plan.profile.Previous) != nil {
			return out, fail("config_conflict")
		}
		id, err := c.install(plan)
		if err != nil {
			return out, err
		}
		s, l, err := c.listener(id)
		if err != nil {
			return out, err
		}
		if err := c.save(managedReceiverDisk{c.state.Revision + 1, id, false, c.epoch}); err != nil {
			l.Close()
			s.guard.Close()
			return out, err
		}
		c.start(s, l)
		out.Status = c.status()
	case "revoke":
		if !in.Confirm || completeInput || in.Review != "" || c.state.ID == "" || c.state.Revoked {
			return out, fail("confirmation_required")
		}
		// Retire the exact durable selection before draining the listener.
		// A definite staging failure leaves the previous selection active;
		// otherwise a stopped listener could silently return after restart.
		// If publication is uncertain, fail closed for this process.
		if err := c.save(managedReceiverDisk{c.state.Revision + 1, c.state.ID, true, c.epoch}); err != nil {
			if c.uncertain {
				c.stop()
				c.plan = nil
			}
			return out, err
		}
		c.stop()
		c.plan = nil
		out.Status = c.status()
	case "export":
		if !in.Confirm || completeInput || in.Review != "" || c.status().Phase != "listening" {
			return out, fail("confirmation_required")
		}
		var err error
		out.Enrollment, err = c.enrollment()
		if err != nil {
			return out, err
		}
		out.Status = c.status()
	default:
		return out, fail("invalid_input")
	}
	return out, nil
}

func (c *managedTLSReceiver) preview(ctx context.Context, p Principal, in ManagedTLSReceiverRequest) (*managedReceiverPlan, error) {
	bad := fail("tls_handoff_configuration")
	u, err := managementorigin.Parse(in.Endpoint)
	site, _ := managementorigin.Parse(c.m.origin)
	if err != nil || !c.bindAllowed(u.Host) || site.Port() == u.Port() || !validHandoffLabel(in.Label) || len(in.SenderCA) > 16<<10 || len(in.SenderCertificate) > 16<<10 {
		return nil, bad
	}
	root, e := parsePublicCertificates([]byte(in.SenderCA))
	peer, q := parsePublicCertificates([]byte(in.SenderCertificate))
	if e != nil || q != nil || len(root) != 1 || len(peer) != 1 || !root[0].IsCA || peer[0].IsCA || bytes.Equal(peer[0].RawSubjectPublicKeyInfo, root[0].RawSubjectPublicKeyInfo) {
		return nil, bad
	}
	now := time.Now()
	roots := x509.NewCertPool()
	roots.AddCert(root[0])
	if _, err := peer[0].Verify(x509.VerifyOptions{CurrentTime: now, Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, bad
	}
	c.m.mu.RLock()
	previous := hex.EncodeToString(c.m.leaf[:])
	c.m.mu.RUnlock()
	if c.confirm(ctx, previous) != nil {
		return nil, fail("config_conflict")
	}
	// Never reuse the management certificate or its key as the transport identity.
	raw, err := readLocalPrivateInput(c.m.source, handoffLimit)
	defer clear(raw)
	currentOrigin, _ := managementorigin.Parse(c.m.origin)
	_, key, live, materialErr := managementTLSMaterial(raw, currentOrigin.Hostname())
	clear(key)
	peerPin := handoffCertSum(peer[0].Raw)
	if err != nil || materialErr != nil || len(live) == 0 || handoffCertSum(live[0].Raw) != previous ||
		peerPin == previous || bytes.Equal(peer[0].RawSubjectPublicKeyInfo, live[0].RawSubjectPublicKeyInfo) {
		return nil, bad
	}
	expires := minTime(now.Add(30*24*time.Hour), minTime(root[0].NotAfter, peer[0].NotAfter)).UTC().Truncate(time.Second)
	if !expires.After(now.Add(time.Minute)) {
		return nil, bad
	}
	cfg := handoffProfile{Version: 3, Endpoint: in.Endpoint, Bind: u.Host, PeerFingerprint: peerPin, SiteOrigin: c.m.origin, SiteInput: c.m.source, Previous: previous, Expires: expires.Format(time.RFC3339), Label: in.Label}
	return &managedReceiverPlan{NewID(), p.authority, now.Add(3 * time.Minute), cfg, in.SenderCA}, nil
}

func createManagedTransportIdentity(ip net.IP, expires time.Time) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	start := time.Now().Add(-time.Minute)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Happy private transport CA"},
		NotBefore: start, NotAfter: expires, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, ca.Public(), ca)
	if err != nil {
		return nil, nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: start, NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature}
	if ip != nil {
		leaf.IPAddresses = []net.IP{ip}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), ca)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	defer clear(keyDER)
	public := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	identity, err := json.Marshal(map[string]string{
		"certificatePEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) + string(public),
		"privateKeyPEM":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	})
	return public, identity, err
}

func (c *managedTLSReceiver) install(p *managedReceiverPlan) (string, error) {
	failWrite := fail("storage_failed")
	id := NewID()
	if c.root.Mkdir(id, 0700) != nil {
		return "", failWrite
	}
	dir := filepath.Join(c.dir, id)
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return "", failWrite
	}
	defer root.Close()
	if root.Mkdir("guard", 0700) != nil {
		return "", failWrite
	}
	q := p.profile
	q.GuardDirectory = filepath.Join(dir, "guard")
	q.Transport = filepath.Join(dir, "identity.json")
	q.PeerCA = filepath.Join(dir, "sender-ca.pem")
	grant := make([]byte, 32)
	if _, err := rand.Read(grant); err != nil {
		return "", failWrite
	}
	q.Grant = hex.EncodeToString(grant)
	clear(grant)
	u, _ := managementorigin.Parse(q.Endpoint)
	exp, _ := time.Parse(time.RFC3339, q.Expires)
	ca, transport, err := createManagedTransportIdentity(net.ParseIP(u.Hostname()), exp)
	defer clear(transport)
	if err != nil {
		return "", failWrite
	}
	profile, err := json.Marshal(q)
	defer clear(profile)
	if err != nil {
		return "", failWrite
	}
	for _, v := range []struct {
		name string
		raw  []byte
	}{
		{"receiver-ca.pem", ca}, {"identity.json", transport}, {"sender-ca.pem", []byte(p.ca)}, {"profile.json", profile},
	} {
		if writeManagedReceiverFile(root, v.name, v.raw) != nil {
			return "", failWrite
		}
	}
	if syncOwnedDNSDir(root) != nil || syncOwnedDNSDir(c.root) != nil {
		return "", failWrite
	}
	return id, nil
}

func writeManagedReceiverFile(root *os.Root, name string, raw []byte) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

func (c *managedTLSReceiver) save(state managedReceiverDisk) error {
	raw, _ := json.Marshal(state)
	temp := ".selection-" + NewID()
	defer c.root.Remove(temp)
	if writeManagedReceiverFile(c.root, temp, raw) != nil {
		return fail("storage_failed")
	}
	if c.root.Rename(temp, receiverIndex) != nil || syncOwnedDNSDir(c.root) != nil {
		c.uncertain = true
		return fail("outcome_unknown")
	}
	c.state = state
	return nil
}

func (c *managedTLSReceiver) enrollment() (string, error) {
	s, err := openHandoff(filepath.Join(c.dir, c.state.ID, "profile.json"), true)
	if err != nil {
		return "", err
	}
	defer s.guard.Close()
	ca, err := readLocalPrivateInput(filepath.Join(c.dir, c.state.ID, "receiver-ca.pem"), 16<<10)
	if err != nil || !s.grantCurrent() {
		return "", fail("tls_handoff_configuration")
	}
	pin := handoffCertSum(s.tls.Certificates[0].Certificate[0])
	q := s.cfg
	out, err := json.MarshalIndent(map[string]any{
		"version": q.Version, "endpoint": q.Endpoint, "bind": q.Bind, "siteOrigin": q.SiteOrigin,
		"previousLeaf": q.Previous, "peerFingerprint": pin, "receiverCAPEM": string(ca),
		"grant": q.Grant, "expires": q.Expires, "label": q.Label,
	}, "", "  ")
	return string(out), err
}
