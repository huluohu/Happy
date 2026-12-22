package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Only synthetic test candidates implement this private memory adapter. No
// concrete production signer, input parser or provider configuration exists.
type sharedTLSMemoryCandidate interface {
	sharedTLSModelCandidate
	MemoryCertificate(context.Context) (tls.Certificate, error)
}
type sharedTLSMemoryOptions struct {
	TestRootPEM                 []byte
	MinVersion, MaxVersion      uint16
	ExpectedPeerName            string
	ClientTime                  func() time.Time
	HandshakeTimeout, IOTimeout time.Duration
}
type SharedTLSMemoryObservation struct {
	Mode             string `json:"mode"`
	Version          uint16 `json:"version"`
	CipherSuite      uint16 `json:"cipherSuite"`
	VerifiedChains   int    `json:"verifiedChains"`
	LeafSHA256       string `json:"leafSHA256"`
	InventorySHA256  string `json:"inventorySHA256"`
	ModelRevision    uint64 `json:"modelRevision"`
	ActualTLS        bool   `json:"actualTLS"`
	ExternalListener bool   `json:"externalListener"`
	ProductionReady  bool   `json:"productionReady"`
	TestRootsOnly    bool   `json:"testRootsOnly"`
}
type SharedTLSMemoryCapability struct {
	Mode             string `json:"mode"`
	Configured       bool   `json:"configured"`
	ExternalListener bool   `json:"externalListener"`
	ProductionReady  bool   `json:"productionReady"`
}
type sharedTLSMemoryData struct {
	lease                *sharedTLSModelBorrow
	parent               context.Context
	client, server       *tls.Conn
	rawClient, rawServer net.Conn
	observation          SharedTLSMemoryObservation
	closeOnce            sync.Once
	stateMu              sync.Mutex
	ioGate               chan struct{}
	closed               bool
	handshaking          bool
	stop                 func() bool
	timeout              time.Duration
}
type sharedTLSMemorySession struct{ *sharedTLSMemoryData }

func (sharedTLSMemorySession) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[synthetic memory TLS session]")
}
func (sharedTLSMemorySession) MarshalJSON() ([]byte, error) {
	return []byte(`"[synthetic memory TLS session]"`), nil
}
func (g *Gateway) InspectMemoryTLSCapability(p Principal) (SharedTLSMemoryCapability, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.referenceOwnerLocked(p); e != nil {
		return SharedTLSMemoryCapability{}, e
	}
	result := SharedTLSMemoryCapability{Mode: "synthetic-memory-tls"}
	for _, s := range g.sharedTLSModels {
		if s.active != nil && !s.fenced {
			if _, ok := s.active.candidate.(sharedTLSMemoryCandidate); ok {
				result.Configured = true
			}
		}
	}
	return result, nil
}

func memoryTLSError(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fail("tls_memory_timeout")
		}
		return fail("tls_memory_cancelled")
	}
	return fail("tls_memory_failed")
}
func (g *Gateway) memoryTLSNow() time.Time { g.mu.Lock(); defer g.mu.Unlock(); return g.now() }
func memoryTLSTime(read func() time.Time) func() time.Time {
	return func() (now time.Time) {
		defer func() {
			if recover() != nil {
				now = time.Unix(0, 0)
			}
		}()
		return read()
	}
}
func memoryTLSCertificate(ctx context.Context, c sharedTLSMemoryCandidate) (cert tls.Certificate, err error) {
	defer func() {
		if recover() != nil {
			cert = tls.Certificate{}
			err = fail("tls_memory_unavailable")
		}
	}()
	return c.MemoryCertificate(ctx)
}

type memoryTLSGuardSigner struct {
	lease  *sharedTLSModelBorrow
	ctx    context.Context
	signer crypto.Signer
}

func (memoryTLSGuardSigner) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[memory TLS guarded signer]")
}
func (memoryTLSGuardSigner) MarshalJSON() ([]byte, error) {
	return []byte(`"[memory TLS guarded signer]"`), nil
}
func (s memoryTLSGuardSigner) Public() (public crypto.PublicKey) {
	defer func() {
		if recover() != nil {
			public = nil
		}
	}()
	return s.signer.Public()
}
func (s memoryTLSGuardSigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	defer func() {
		if recover() != nil {
			signature = nil
			err = fail("tls_memory_unavailable")
		}
	}()
	if s.ctx.Err() != nil {
		return nil, memoryTLSError(s.ctx)
	}
	if _, e := s.lease.Observe(s.ctx); e != nil {
		return nil, fail("tls_memory_unavailable")
	}
	return s.signer.Sign(random, message, opts)
}
func memoryTLSRoots(raw []byte) (*x509.CertPool, error) {
	if len(raw) == 0 || len(raw) > 64<<10 {
		return nil, fail("tls_memory_test_roots_required")
	}
	certs, e := parsePublicCertificates(bytes.Clone(raw))
	if e != nil {
		return nil, fail("tls_memory_test_roots_required")
	}
	pool := x509.NewCertPool()
	count := 0
	for _, c := range certs {
		if c.IsCA && c.KeyUsage&x509.KeyUsageCertSign != 0 {
			pool.AddCert(c)
			count++
		}
	}
	if count == 0 {
		return nil, fail("tls_memory_test_roots_required")
	}
	return pool, nil
}
func (g *Gateway) pinnedMemoryCertificate(ctx context.Context, h *sharedTLSModelBorrow) (tls.Certificate, error) {
	source, ok := h.version.candidate.(sharedTLSMemoryCandidate)
	if !ok {
		return tls.Certificate{}, fail("tls_memory_unavailable")
	}
	supplied, e := memoryTLSCertificate(ctx, source)
	if e != nil {
		return tls.Certificate{}, fail("tls_memory_unavailable")
	}
	signer, ok := supplied.PrivateKey.(crypto.Signer)
	if !ok || signer == nil {
		return tls.Certificate{}, fail("tls_memory_unavailable")
	}
	g.mu.Lock()
	var pem string
	for _, s := range g.state.Services {
		if s.Name == h.version.publication.Binding.Certificate && s.Enabled {
			pem = s.CertificatePEM
		}
	}
	g.mu.Unlock()
	approved, e := parsePublicCertificates([]byte(pem))
	if e != nil || len(approved) == 0 || len(approved) != len(supplied.Certificate) {
		return tls.Certificate{}, fail("tls_memory_unavailable")
	}
	chain := make([][]byte, len(approved))
	for i, c := range approved {
		if !bytes.Equal(c.Raw, supplied.Certificate[i]) {
			return tls.Certificate{}, fail("tls_memory_unavailable")
		}
		chain[i] = bytes.Clone(c.Raw)
	}
	pub, e := x509.MarshalPKIXPublicKey(signer.Public())
	if e != nil {
		return tls.Certificate{}, fail("tls_memory_unavailable")
	}
	hash := sha256.Sum256(pub)
	if hex.EncodeToString(hash[:]) != h.version.publication.Binding.SPKI || pairProofAlgorithm(signer.Public()) == "" {
		return tls.Certificate{}, fail("tls_memory_unavailable")
	}
	return tls.Certificate{Certificate: chain, PrivateKey: memoryTLSGuardSigner{h, ctx, signer}, Leaf: approved[0]}, nil
}
func (g *Gateway) openSharedTLSMemory(ctx context.Context, listener, serverName string, o sharedTLSMemoryOptions) (session *sharedTLSMemorySession, err error) {
	var created *sharedTLSMemorySession
	var lease *sharedTLSModelBorrow
	success := false
	var results chan error
	outstanding := 0
	defer func() {
		if recover() != nil {
			session = nil
			err = fail("tls_memory_unavailable")
		}
		if !success {
			if created != nil {
				created.Close()
				for outstanding > 0 {
					<-results
					outstanding--
				}
				created.finishHandshake()
			} else if lease != nil {
				lease.Release()
			}
		}
	}()
	if ctx == nil || ctx.Err() != nil {
		return nil, memoryTLSError(ctx)
	}
	roots, e := memoryTLSRoots(o.TestRootPEM)
	if e != nil {
		return nil, e
	}
	if o.MinVersion == 0 {
		o.MinVersion = tls.VersionTLS12
	}
	if o.MaxVersion == 0 {
		o.MaxVersion = tls.VersionTLS13
	}
	if o.MinVersion < tls.VersionTLS12 || o.MaxVersion > tls.VersionTLS13 || o.MinVersion > o.MaxVersion {
		return nil, fail("tls_memory_version_unavailable")
	}
	if o.HandshakeTimeout == 0 {
		o.HandshakeTimeout = 2 * time.Second
	}
	if o.IOTimeout == 0 {
		o.IOTimeout = 2 * time.Second
	}
	if o.HandshakeTimeout < 0 || o.HandshakeTimeout > 2*time.Second || o.IOTimeout < 0 || o.IOTimeout > 2*time.Second || len(o.ExpectedPeerName) > 253 {
		return nil, fail("tls_memory_options_invalid")
	}
	handshake, cancel := context.WithTimeout(ctx, o.HandshakeTimeout)
	defer cancel()
	lease, e = g.acquireSharedTLSModel(handshake, listener, serverName)
	if e != nil {
		return nil, e
	}
	certificate, e := g.pinnedMemoryCertificate(handshake, lease)
	if e != nil {
		if handshake.Err() != nil {
			return nil, memoryTLSError(handshake)
		}
		return nil, e
	}
	clientTime := o.ClientTime
	if clientTime == nil {
		clientTime = g.memoryTLSNow
	}
	expected := o.ExpectedPeerName
	if expected == "" {
		expected = serverName
	}
	serverConfig := &tls.Config{MinVersion: o.MinVersion, MaxVersion: o.MaxVersion, SessionTicketsDisabled: true, NextProtos: []string{"happy-memory/1"}, Time: memoryTLSTime(g.memoryTLSNow), Rand: rand.Reader, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.EqualFold(hello.ServerName, serverName) {
			return nil, fail("tls_memory_unavailable")
		}
		if _, e := lease.Observe(handshake); e != nil {
			return nil, fail("tls_memory_unavailable")
		}
		return &certificate, nil
	}}
	clientConfig := &tls.Config{MinVersion: o.MinVersion, MaxVersion: o.MaxVersion, RootCAs: roots, ServerName: serverName, SessionTicketsDisabled: true, NextProtos: []string{"happy-memory/1"}, Time: memoryTLSTime(clientTime), VerifyConnection: func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return fail("tls_memory_failed")
		}
		return state.PeerCertificates[0].VerifyHostname(expected)
	}}
	rawClient, rawServer := net.Pipe()
	created = &sharedTLSMemorySession{&sharedTLSMemoryData{lease: lease, parent: ctx, rawClient: rawClient, rawServer: rawServer, timeout: o.IOTimeout, ioGate: make(chan struct{}, 1), handshaking: true}}
	created.client = tls.Client(rawClient, clientConfig)
	created.server = tls.Server(rawServer, serverConfig)
	stopParent := context.AfterFunc(ctx, created.Close)
	created.stateMu.Lock()
	if created.closed {
		stopParent()
	} else {
		created.stop = stopParent
	}
	created.stateMu.Unlock()
	if deadline, ok := handshake.Deadline(); ok {
		rawClient.SetDeadline(deadline)
		rawServer.SetDeadline(deadline)
	}
	stopHandshake := context.AfterFunc(handshake, created.Close)
	defer stopHandshake()
	results = make(chan error, 2)
	outstanding = 2
	go func() { results <- safeMemoryHandshake(created.server, handshake) }()
	go func() { results <- safeMemoryHandshake(created.client, handshake) }()
	first := <-results
	outstanding--
	if first != nil {
		created.Close()
	}
	second := <-results
	outstanding--
	created.finishHandshake()
	stopHandshake()
	if first != nil || second != nil {
		return nil, memoryTLSError(handshake)
	}
	if ctx.Err() != nil || handshake.Err() != nil {
		return nil, memoryTLSError(handshake)
	}
	observed, e := lease.Observe(handshake)
	if e != nil {
		return nil, e
	}
	state := created.client.ConnectionState()
	if !state.HandshakeComplete || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.NegotiatedProtocol != "happy-memory/1" {
		return nil, fail("tls_memory_failed")
	}
	leafHash := sha256.Sum256(state.PeerCertificates[0].Raw)
	created.observation = SharedTLSMemoryObservation{Mode: "synthetic-memory-tls", Version: state.Version, CipherSuite: state.CipherSuite, VerifiedChains: len(state.VerifiedChains), LeafSHA256: hex.EncodeToString(leafHash[:]), InventorySHA256: observed.CertificateSHA256, ModelRevision: observed.Revision, ActualTLS: true, TestRootsOnly: true}
	rawClient.SetDeadline(time.Time{})
	rawServer.SetDeadline(time.Time{})
	created.stateMu.Lock()
	closed := created.closed
	created.stateMu.Unlock()
	if closed {
		return nil, memoryTLSError(ctx)
	}
	success = true
	return created, nil
}
func (s *sharedTLSMemorySession) Observation() (SharedTLSMemoryObservation, error) {
	if s == nil || s.sharedTLSMemoryData == nil {
		return SharedTLSMemoryObservation{}, fail("tls_memory_unavailable")
	}
	s.stateMu.Lock()
	closed := s.closed
	s.stateMu.Unlock()
	if closed {
		return SharedTLSMemoryObservation{}, fail("tls_memory_closed")
	}
	if _, e := s.lease.Observe(context.Background()); e != nil {
		s.Close()
		return SharedTLSMemoryObservation{}, e
	}
	return s.observation, nil
}
func (s *sharedTLSMemorySession) Exchange(ctx context.Context, payload []byte) ([]byte, error) {
	if s == nil || s.sharedTLSMemoryData == nil || ctx == nil {
		return nil, fail("tls_memory_unavailable")
	}
	if len(payload) > 64<<10 {
		return nil, fail("tls_memory_size_limit")
	}
	if ctx.Err() != nil {
		return nil, memoryTLSError(ctx)
	}
	operation, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	select {
	case s.ioGate <- struct{}{}:
		defer func() { <-s.ioGate }()
	case <-operation.Done():
		return nil, memoryTLSError(operation)
	}
	s.stateMu.Lock()
	closed := s.closed
	s.stateMu.Unlock()
	if closed {
		return nil, fail("tls_memory_closed")
	}
	// Cancelling the parent closes the session from another goroutine; an
	// exchange started after that must not borrow the lease in the meantime.
	if s.parent != nil && s.parent.Err() != nil {
		return nil, memoryTLSError(s.parent)
	}
	if ctx.Err() != nil {
		return nil, memoryTLSError(ctx)
	}
	if _, e := s.lease.Observe(operation); e != nil {
		s.Close()
		return nil, e
	}
	stop := context.AfterFunc(operation, s.Close)
	defer func() { stop(); cancel() }()
	deadline, _ := operation.Deadline()
	s.rawClient.SetDeadline(deadline)
	s.rawServer.SetDeadline(deadline)
	serverResult := make(chan error, 1)
	go func() {
		echo := make([]byte, len(payload))
		_, e := io.ReadFull(s.server, echo)
		if e == nil {
			_, e = s.server.Write(echo)
		}
		serverResult <- e
	}()
	_, writeErr := s.client.Write(payload)
	answer := make([]byte, len(payload))
	var readErr error
	if writeErr == nil {
		_, readErr = io.ReadFull(s.client, answer)
	}
	if writeErr != nil || readErr != nil {
		s.Close()
	}
	serverErr := <-serverResult
	if writeErr != nil || readErr != nil || serverErr != nil || operation.Err() != nil {
		s.Close()
		return nil, memoryTLSError(operation)
	}
	if _, e := s.lease.Observe(operation); e != nil {
		s.Close()
		return nil, e
	}
	stop()
	s.rawClient.SetDeadline(time.Time{})
	s.rawServer.SetDeadline(time.Time{})
	return answer, nil
}
func (s *sharedTLSMemorySession) Close() {
	if s == nil || s.sharedTLSMemoryData == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.stateMu.Lock()
		s.closed = true
		stop := s.stop
		s.stop = nil
		s.stateMu.Unlock()
		if stop != nil {
			stop()
		}
		s.rawClient.Close()
		s.rawServer.Close()
	})
	s.stateMu.Lock()
	release := !s.handshaking
	s.stateMu.Unlock()
	if release {
		s.lease.Release()
	}
}

func safeMemoryHandshake(conn *tls.Conn, ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = fail("tls_memory_failed")
		}
	}()
	return conn.HandshakeContext(ctx)
}
func (s *sharedTLSMemorySession) finishHandshake() {
	s.stateMu.Lock()
	s.handshaking = false
	closed := s.closed
	s.stateMu.Unlock()
	if closed {
		s.lease.Release()
	}
}
