package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedTLSMemoryProtocolContractExists(t *testing.T) {
	if !reflect.ValueOf(openTest(t)).MethodByName("InspectMemoryTLSCapability").IsValid() {
		t.Fatal("missing actual in-memory TLS protocol capability contract")
	}
}

type memoryTLSFixtureBackend struct {
	*fakeSharedTLSBackend
	certificates    map[string]tls.Certificate
	certificateMode string
}
type memoryTLSFixtureCandidate struct {
	sharedTLSModelCandidate
	certificate tls.Certificate
	owner       *memoryTLSFixtureBackend
}

func (c *memoryTLSFixtureCandidate) MemoryCertificate(ctx context.Context) (tls.Certificate, error) {
	if e := c.Check(ctx); e != nil {
		return tls.Certificate{}, e
	}
	switch c.owner.certificateMode {
	case "error":
		return tls.Certificate{}, errors.New("PRIVATE-CERTIFICATE-ERROR")
	case "panic":
		panic("PRIVATE-CERTIFICATE-PANIC")
	}
	return c.certificate, nil
}
func (s *memoryTLSFixtureBackend) PrepareSharedTLS(ctx context.Context, p signerReferencePublication) (sharedTLSModelCandidate, error) {
	base, e := s.fakeSharedTLSBackend.PrepareSharedTLS(ctx, p)
	if base == nil {
		return nil, e
	}
	return &memoryTLSFixtureCandidate{base, s.certificates[p.Binding.CertificateSHA256], s}, e
}
func memoryFixtureCertificate(t *testing.T, g *Gateway, d SharedTLSBindingDraft, key crypto.Signer) (tls.Certificate, []byte) {
	t.Helper()
	var pem string
	for _, s := range g.state.Services {
		if s.Name == d.Reference.Certificate {
			pem = s.CertificatePEM
		}
	}
	certs, e := parsePublicCertificates([]byte(pem))
	if e != nil {
		t.Fatal(e)
	}
	chain := make([][]byte, len(certs))
	for i, c := range certs {
		chain[i] = bytes.Clone(c.Raw)
	}
	root := []byte{}
	for _, s := range g.state.Services {
		if s.Name == d.Reference.Certificate {
			root = []byte(s.CertificatePEM)
		}
	}
	// Input is public chain only; factory builds a new explicit pool. Supplying
	// leaf+root here is narrowed to CA-only roots by the adapter implementation.
	return tls.Certificate{Certificate: chain, PrivateKey: key}, root
}
func memoryTLSFixture(t *testing.T) (*Gateway, Principal, SharedTLSBindingDraft, *memoryTLSFixtureBackend, []byte) {
	t.Helper()
	g, p, d, base, a := prepareJournalGateway(t, false)
	fake := &fakeSharedTLSBackend{journalFixtureBackend: base, keys: map[string]*pairFixtureSource{d.Reference.ID: base.pairFixtureSource}, heads: map[string]uint64{}, txns: map[string]signerReferencePublication{}, closes: map[string]int{}}
	draft := SharedTLSBindingDraft{Reference: d}
	cert, root := memoryFixtureCertificate(t, g, draft, base.signer)
	source := &memoryTLSFixtureBackend{fake, map[string]tls.Certificate{d.Fingerprint: cert}, ""}
	g.signerPairSource = source
	if e := g.attachSignerReferenceJournal(a, source.namespace, true); e != nil {
		t.Fatal(e)
	}
	v := tlsModelStage(t, g, p, draft)
	tlsModelCommit(t, g, p, v, "memory-protocol-binding")
	return g, p, draft, source, root
}
func TestSharedTLSMemoryActualHandshakeAndEncryptedExchange(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			g, p, d, _, roots := memoryTLSFixture(t)
			session, e := g.openSharedTLSMemory(context.Background(), d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: roots, MinVersion: version, MaxVersion: version})
			if e != nil {
				t.Fatal("actual handshake", e)
			}
			defer session.Close()
			report, e := session.Observation()
			if e != nil || !report.ActualTLS || report.ExternalListener || report.ProductionReady || !report.TestRootsOnly || report.Version != version || report.VerifiedChains < 1 || report.ModelRevision != 1 || report.InventorySHA256 != d.Reference.Fingerprint || report.CipherSuite == 0 {
				t.Fatal("invented/missing protocol evidence", report, e)
			}
			message := append([]byte("synthetic encrypted bytes\x00"), bytes.Repeat([]byte{0, 255, 128, 1}, 2048)...)
			echo, e := session.Exchange(context.Background(), message)
			if e != nil || !bytes.Equal(echo, message) {
				t.Fatal("encrypted exchange", e)
			}
			capability, e := g.InspectMemoryTLSCapability(p)
			if e != nil || !capability.Configured || capability.ExternalListener || capability.ProductionReady {
				t.Fatal(capability, e)
			}
			if len(g.forwards) != 0 || len(g.httpListeners) != 0 {
				t.Fatal("memory transport opened real listener")
			}
		})
	}
}

func memoryAlgorithmFixture(t *testing.T, algorithm string) (*Gateway, Principal, SharedTLSBindingDraft, *memoryTLSFixtureBackend, []byte) {
	t.Helper()
	g, p, d, base, a := prepareJournalGateway(t, false)
	now := g.now()
	_, caKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var signer crypto.Signer
	switch algorithm {
	case "ed25519":
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		signer = key
	case "p256":
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		signer = key
	case "rsa2048":
		key, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		signer = key
	default:
		t.Fatal("unsupported fixture algorithm")
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(31), Subject: pkix.Name{CommonName: "Happy ephemeral memory test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, e = x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(32), Subject: pkix.Name{CommonName: "Happy ephemeral memory test leaf"}, DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, signer.Public(), caKey)
	if e != nil {
		t.Fatal(e)
	}
	roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), roots...)
	plan, e := g.PreviewPublicCertificate(p, "memory-"+algorithm, string(chain), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "public-algorithm-fixture"); e != nil {
		t.Fatal(e)
	}
	key := &pairFixtureSource{signer: signer, ref: SignerReference{ID: "memory-" + algorithm, Revision: 1, Provider: "synthetic-v1"}, actor: p.Actor, object: plan.After.Name, generation: 1}
	state, _ := g.Snapshot(p)
	d.Certificate = plan.After.Name
	d.Fingerprint = plan.After.CertificateSHA256
	d.Reference = key.ref
	d.Version = state.Version
	fake := &fakeSharedTLSBackend{journalFixtureBackend: base, keys: map[string]*pairFixtureSource{key.ref.ID: key}, heads: map[string]uint64{}, txns: map[string]signerReferencePublication{}, closes: map[string]int{}}
	source := &memoryTLSFixtureBackend{fake, map[string]tls.Certificate{d.Fingerprint: {Certificate: [][]byte{leafDER, caDER}, PrivateKey: signer}}, ""}
	g.signerPairSource = source
	if e = g.attachSignerReferenceJournal(a, source.namespace, true); e != nil {
		t.Fatal(e)
	}
	draft := SharedTLSBindingDraft{Reference: d}
	v := tlsModelStage(t, g, p, draft)
	tlsModelCommit(t, g, p, v, "memory-algorithm-binding")
	return g, p, draft, source, roots
}
func TestSharedTLSMemoryAlgorithmsActuallyHandshakeBothVersions(t *testing.T) {
	for _, algorithm := range []string{"ed25519", "p256", "rsa2048"} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(algorithm+"/"+tls.VersionName(version), func(t *testing.T) {
				g, _, d, _, roots := memoryAlgorithmFixture(t, algorithm)
				session, e := g.openSharedTLSMemory(context.Background(), d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: roots, MinVersion: version, MaxVersion: version})
				if e != nil {
					t.Fatal(algorithm, version, e)
				}
				defer session.Close()
				r, e := session.Observation()
				if e != nil || r.Version != version || r.VerifiedChains == 0 {
					t.Fatal(r, e)
				}
				for _, message := range [][]byte{nil, []byte("actual crypto protocol"), bytes.Repeat([]byte{0, 255}, 32<<10)} {
					echo, e := session.Exchange(context.Background(), message)
					if e != nil || !bytes.Equal(echo, message) {
						t.Fatal("actual encrypted boundary", len(message), e)
					}
				}
			})
		}
	}
}
func TestSharedTLSMemoryTrustIdentityTimeProviderAndVersionsFailClosed(t *testing.T) {
	for _, mode := range []string{"nil-roots", "wrong-root", "wrong-peer", "expired-client-time", "unknown-sni", "old-tls", "inverted-version", "provider-error", "provider-panic", "wrong-chain", "wrong-key", "no-memory-provider"} {
		t.Run(mode, func(t *testing.T) {
			g, _, d, s, roots := memoryTLSFixture(t)
			options := sharedTLSMemoryOptions{TestRootPEM: roots}
			name := "example.test"
			switch mode {
			case "nil-roots":
				options.TestRootPEM = nil
			case "wrong-root":
				_, root, _, _ := certificateFixture(t, false)
				options.TestRootPEM = root
			case "wrong-peer":
				options.ExpectedPeerName = "unapproved.test"
			case "expired-client-time":
				later := g.now().Add(2 * time.Minute)
				options.ClientTime = func() time.Time { return later }
			case "unknown-sni":
				name = "unapproved.test"
			case "old-tls":
				options.MinVersion = tls.VersionTLS10
			case "inverted-version":
				options.MinVersion = tls.VersionTLS13
				options.MaxVersion = tls.VersionTLS12
			case "provider-error":
				s.certificateMode = "error"
			case "provider-panic":
				s.certificateMode = "panic"
			case "wrong-chain":
				candidate := g.sharedTLSModels[d.Reference.Listen].active.candidate.(*memoryTLSFixtureCandidate)
				candidate.certificate.Certificate = [][]byte{{1, 2, 3}}
			case "wrong-key":
				candidate := g.sharedTLSModels[d.Reference.Listen].active.candidate.(*memoryTLSFixtureCandidate)
				_, wrong, _ := ed25519.GenerateKey(rand.Reader)
				candidate.certificate.PrivateKey = wrong
			case "no-memory-provider":
				candidate := g.sharedTLSModels[d.Reference.Listen].active.candidate.(*memoryTLSFixtureCandidate)
				g.sharedTLSModels[d.Reference.Listen].active.candidate = candidate.sharedTLSModelCandidate
			}
			session, e := g.openSharedTLSMemory(context.Background(), d.Reference.Listen, name, options)
			if e == nil || session != nil || strings.Contains(e.Error(), "PRIVATE") {
				if session != nil {
					session.Close()
				}
				t.Fatal("bad trust/identity/provider/version accepted", mode, e)
			}
			if g.sharedTLSBorrowCount != 0 || len(g.forwards) != 0 || len(g.httpListeners) != 0 {
				t.Fatal("failed factory leaked lease/listener", g.sharedTLSBorrowCount)
			}
		})
	}
}

type hookedMemorySigner struct {
	crypto.Signer
	hook  func()
	signs atomic.Int32
}

func (s *hookedMemorySigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signs.Add(1)
	if s.hook != nil {
		s.hook()
	}
	return s.Signer.Sign(random, message, opts)
}
func TestSharedTLSMemoryActualSigningCancellationDeadlineAndClose(t *testing.T) {
	for _, mode := range []string{"cancel-during-sign", "deadline-during-sign", "parent-session-cancel", "explicit-close", "gateway-close", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			g, _, d, _, roots := memoryTLSFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			options := sharedTLSMemoryOptions{TestRootPEM: roots}
			candidate := g.sharedTLSModels[d.Reference.Listen].active.candidate.(*memoryTLSFixtureCandidate)
			hook := &hookedMemorySigner{Signer: candidate.certificate.PrivateKey.(crypto.Signer)}
			candidate.certificate.PrivateKey = hook
			if mode == "cancel-during-sign" {
				hook.hook = cancel
			}
			if mode == "deadline-during-sign" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(context.Background(), 40*time.Millisecond)
				defer stop()
				hook.hook = func() { <-ctx.Done() }
			}
			session, e := g.openSharedTLSMemory(ctx, d.Reference.Listen, "example.test", options)
			if mode == "cancel-during-sign" || mode == "deadline-during-sign" {
				if e == nil || session != nil || hook.signs.Load() == 0 || g.sharedTLSBorrowCount != 0 {
					if session != nil {
						session.Close()
					}
					t.Fatal("actual signing cancel/deadline", mode, e, hook.signs.Load(), g.sharedTLSBorrowCount)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer session.Close()
			switch mode {
			case "parent-session-cancel":
				cancel()
			case "explicit-close":
				session.Close()
				session.Close()
			case "gateway-close":
				g.Close()
			case "oversize":
				if _, e = session.Exchange(context.Background(), make([]byte, (64<<10)+1)); e == nil {
					t.Fatal("unbounded echo")
				}
				return
			}
			if _, e = session.Exchange(context.Background(), []byte("must not pass")); e == nil {
				t.Fatal("closed/cancelled/gateway lease accepted")
			}
			session.Close()
			if g.sharedTLSBorrowCount != 0 {
				t.Fatal("session lease not released")
			}
		})
	}
}
func TestSharedTLSMemoryRotationKeepsOldConnectionAndRevokesNextOperations(t *testing.T) {
	g, p, d, s, roots := memoryTLSFixture(t)
	old, e := g.openSharedTLSMemory(context.Background(), d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: roots})
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	first, _ := old.Observation()
	replacement := addTLSReplacement(t, g, p, s.fakeSharedTLSBackend, d)
	replacement.ExpectedRevision = 1
	cert, newRoots := memoryFixtureCertificate(t, g, replacement, s.keys[replacement.Reference.Reference.ID].signer)
	s.certificates[replacement.Reference.Fingerprint] = cert
	next := tlsModelStage(t, g, p, replacement)
	tlsModelCommit(t, g, p, next, "actual-memory-rotation")
	current, e := g.openSharedTLSMemory(context.Background(), d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: newRoots})
	if e != nil {
		t.Fatal(e)
	}
	defer current.Close()
	second, _ := current.Observation()
	if first.ModelRevision != 1 || second.ModelRevision != 2 || first.LeafSHA256 == second.LeafSHA256 {
		t.Fatal("rotation did not change actual peer", first, second)
	}
	if echo, e := old.Exchange(context.Background(), []byte("old verified connection")); e != nil || string(echo) != "old verified connection" {
		t.Fatal("old valid TLS connection lost", e)
	}
	s.keys[d.Reference.Reference.ID].mu.Lock()
	s.keys[d.Reference.Reference.ID].locked = true
	s.keys[d.Reference.Reference.ID].mu.Unlock()
	if _, e = old.Exchange(context.Background(), []byte("revoked")); e == nil {
		t.Fatal("revoked old signer lease kept working")
	}
	if _, e = current.Exchange(context.Background(), []byte("new remains valid")); e != nil {
		t.Fatal("other generation poisoned", e)
	}
	key := s.keys[replacement.Reference.Reference.ID]
	key.mu.Lock()
	key.generation++
	key.mu.Unlock()
	if _, e = g.openSharedTLSMemory(context.Background(), d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: newRoots}); e == nil {
		t.Fatal("revoked active version handshook")
	}
	if _, e = current.Exchange(context.Background(), []byte("revoked active")); e == nil {
		t.Fatal("revoked active exchanged")
	}
}
func TestSharedTLSMemoryOpaqueDiagnosticsAndQueuedContext(t *testing.T) {
	g, p, d, _, roots := memoryTLSFixture(t)
	session, e := g.openSharedTLSMemory(context.Background(), d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: roots})
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	for _, value := range []any{session, *session} {
		raw, _ := json.Marshal(value)
		text := fmt.Sprintf("%+v %#v", value, value) + string(raw)
		if strings.Contains(text, p.Session) || strings.Contains(text, d.Reference.Reference.ID) || strings.Contains(text, "PRIVATE KEY") {
			t.Fatal("memory session exposed signer")
		}
	}
	// Hold the serialization boundary to model an already-running operation;
	// queued callers still need their own cancellation/deadline to be honored.
	session.ioGate <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := session.Exchange(ctx, []byte("queued")); done <- e }()
	returned := false
	select {
	case e := <-done:
		returned = true
		if e == nil {
			t.Error("queued expired exchange accepted")
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("queued exchange ignored its deadline")
	}
	<-session.ioGate
	if !returned {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("queued cleanup stalled")
		}
	}
}

func TestSharedTLSMemoryHandshakeRetainsSignerLeaseUntilJoin(t *testing.T) {
	for _, mode := range []string{"cancel", "gateway-close"} {
		t.Run(mode, func(t *testing.T) {
			g, p, d, source, roots := memoryTLSFixture(t)
			old := g.sharedTLSModels[d.Reference.Listen].active
			oldID := old.publication.ID
			candidate := old.candidate.(*memoryTLSFixtureCandidate)
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			var unblock sync.Once
			defer unblock.Do(func() { close(release) })
			candidate.certificate.PrivateKey = &hookedMemorySigner{Signer: candidate.certificate.PrivateKey.(crypto.Signer), hook: func() { entered <- struct{}{}; <-release }}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				session, e := g.openSharedTLSMemory(ctx, d.Reference.Listen, "example.test", sharedTLSMemoryOptions{TestRootPEM: roots})
				if session != nil {
					session.Close()
				}
				done <- e
			}()
			awaitPairSignal(t, entered)
			if mode == "cancel" {
				d.ExpectedRevision = 1
				next := tlsModelStage(t, g, p, d)
				tlsModelCommit(t, g, p, next, "retire-during-sign")
				cancel()
			} else {
				g.Close()
			}
			// The key lease must remain owned until the real TLS Sign call exits, even
			// when the pipe is closed and the old published binding has retired.
			time.Sleep(50 * time.Millisecond)
			source.mu.Lock()
			closedBeforeSignExit := source.closes[oldID]
			source.mu.Unlock()
			if closedBeforeSignExit != 0 {
				t.Error("candidate closed while actual TLS signer still executing", closedBeforeSignExit)
			}
			unblock.Do(func() { close(release) })
			select {
			case e := <-done:
				if e == nil {
					t.Error("cancel/closed handshake returned usable session")
				}
			case <-time.After(time.Second):
				t.Fatal("handshake goroutines failed to join")
			}
			source.mu.Lock()
			closedAfterJoin := source.closes[oldID]
			source.mu.Unlock()
			if closedAfterJoin != 1 || g.sharedTLSBorrowCount != 0 {
				t.Fatal("signer lease not released exactly once after join", closedAfterJoin, g.sharedTLSBorrowCount)
			}
		})
	}
}

func TestSharedTLSMemoryDefaultCapabilityCannotEnableProduction(t *testing.T) {
	g := openTest(t)
	report, e := g.InspectMemoryTLSCapability(owner)
	if e != nil || report.Configured || report.ProductionReady || report.ExternalListener {
		t.Fatal("default source fabricated readiness", report, e)
	}
	if session, e := g.openSharedTLSMemory(context.Background(), "127.0.0.1:18601", "example.test", sharedTLSMemoryOptions{}); e == nil || session != nil {
		t.Fatal("default/rootless factory opened transport")
	}
}
