//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"happy.local/happy/internal/managementorigin"
)

const handoffPath = "/v1/certificate"
const handoffLimit = 96 << 10
const handoffReceiptFile = "certificate-handoff.json"

type handoffProfile struct {
	Version         int    `json:"version"`
	Endpoint        string `json:"endpoint"`
	Bind            string `json:"bind"`
	Transport       string `json:"transportInput"`
	PeerCA          string `json:"peerCA"`
	PeerFingerprint string `json:"peerFingerprint"`
	SiteOrigin      string `json:"siteOrigin"`
	SiteInput       string `json:"siteInput"`
	GuardDirectory  string `json:"guardDirectory"`
	Previous        string `json:"previousLeaf"`
	Next            string `json:"nextLeaf"`
	Grant           string `json:"grant"`
	Expires         string `json:"expires"`
	Label           string `json:"label"`
}

type handoffReceipt struct {
	Before string `json:"before"`
	After  string `json:"after"`
	Phase  string `json:"phase"`
}

type handoffRecord struct {
	Site   string `json:"site"`
	Before string `json:"before"`
	After  string `json:"after"`
	Scope  string `json:"scope,omitempty"`
	Until  string `json:"until,omitempty"`
	Closed bool   `json:"closed,omitempty"`
}

type handoffScope struct {
	cfg            handoffProfile
	source         string
	digest         [32]byte
	guard          *os.Root
	tls            *tls.Config
	transportSPKI  []byte
	generation     uint8
	peerCurrent    func(string) bool
	activatePublic func(string) error
	confirmPublic  func(context.Context, string) error
}

func handoffBind(s string) bool {
	h, v, e := net.SplitHostPort(s)
	port, q := strconv.Atoi(v)
	addr, a := netip.ParseAddr(h)
	return e == nil && q == nil && a == nil && addr.Is4() && addr.String() == h && (addr.IsLoopback() || addr.IsPrivate()) &&
		port >= 1024 && port <= 65535 && strconv.Itoa(port) == v
}

func handoffFile(p string) bool {
	return p != "/" && filepath.IsAbs(p) && filepath.Clean(p) == p
}

func handoffCertSum(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func openHandoff(profile string, receiver bool) (*handoffScope, error) {
	return readHandoff(profile, receiver, true)
}

// Sender enrollment can be recovered even after its transport identity
// expires. Opening a transport for any actual request still checks its time.
func readHandoff(profile string, receiver, liveIdentity bool) (*handoffScope, error) {
	bad := fail("tls_handoff_configuration")
	if !handoffFile(profile) {
		return nil, bad
	}
	raw, e := readLocalPrivateInput(profile, 16<<10)
	if e != nil {
		return nil, bad
	}
	defer clear(raw)
	keys := map[string]bool{"version": true, "endpoint": true, "bind": true, "transportInput": true, "peerCA": true, "peerFingerprint": true,
		"siteOrigin": true, "siteInput": true, "guardDirectory": true, "previousLeaf": true, "nextLeaf": true, "grant": true, "expires": true, "label": true}
	var p handoffProfile
	if strictObject(raw, keys, &p) != nil || !validHandoffProfile(p) || !handoffBind(p.Bind) || !frontendHex(p.PeerFingerprint, 32) ||
		!frontendHex(p.Previous, 32) || p.Previous == p.Next || p.PeerFingerprint == p.Previous || p.PeerFingerprint == p.Next || !handoffFile(p.Transport) || !handoffFile(p.PeerCA) || !handoffFile(p.GuardDirectory) ||
		(receiver && !handoffFile(p.SiteInput)) || (!receiver && p.SiteInput != "") || p.Transport == p.SiteInput || p.PeerCA == p.SiteInput ||
		p.SiteInput == profile {
		return nil, bad
	}
	u, e := managementorigin.Parse(p.Endpoint)
	site, err := managementorigin.Parse(p.SiteOrigin)
	_, port, _ := net.SplitHostPort(p.Bind)
	if e != nil || err != nil || (receiver && u.Port() != port) ||
		(receiver && (p.GuardDirectory == filepath.Dir(p.SiteInput) || pathsOverlapForACMEMapping(p.GuardDirectory, p.SiteInput) || site.Port() == port)) {
		return nil, bad
	}
	v, e := readLocalPrivateInput(p.Transport, handoffLimit)
	if e != nil {
		return nil, bad
	}
	defer clear(v)
	var identity struct {
		Certificate string `json:"certificatePEM"`
		PrivateKey  string `json:"privateKeyPEM"`
	}
	if strictObject(v, map[string]bool{"certificatePEM": true, "privateKeyPEM": true}, &identity) != nil {
		return nil, bad
	}
	certificate, e := tls.X509KeyPair([]byte(identity.Certificate), []byte(identity.PrivateKey))
	if e != nil || len(certificate.Certificate) == 0 {
		return nil, bad
	}
	leaf, e := x509.ParseCertificate(certificate.Certificate[0])
	if e != nil || liveIdentity && (!time.Now().Before(leaf.NotAfter) || time.Now().Before(leaf.NotBefore)) ||
		p.Previous == handoffCertSum(leaf.Raw) || p.Next == handoffCertSum(leaf.Raw) || p.PeerFingerprint == handoffCertSum(leaf.Raw) {
		return nil, bad
	}
	pem, e := readLocalPrivateInput(p.PeerCA, 32<<10)
	if e != nil {
		return nil, bad
	}
	defer clear(pem)
	ca, e := parsePublicCertificates(pem)
	if e != nil || len(ca) != 1 || !ca[0].IsCA {
		return nil, bad
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca[0])
	t := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.DidResume || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || handoffCertSum(state.PeerCertificates[0].Raw) != p.PeerFingerprint {
				return fail("tls_handoff_peer_identity")
			}
			return nil
		}}
	if receiver {
		if leaf.VerifyHostname(u.Hostname()) != nil {
			return nil, bad
		}
		t.ClientAuth = tls.RequireAndVerifyClientCert
		t.ClientCAs = roots
	} else {
		t.RootCAs = roots
		t.ServerName = u.Hostname()
	}
	root, e := openLocalPrivateInputRoot(p.GuardDirectory)
	if e != nil {
		return nil, bad
	}
	return &handoffScope{cfg: p, source: profile, digest: sha256.Sum256(raw), guard: root, tls: t, transportSPKI: leaf.RawSubjectPublicKeyInfo}, nil
}

func (s *handoffScope) current() bool {
	raw, e := readLocalPrivateInput(s.source, 16<<10)
	defer clear(raw)
	if e != nil || sha256.Sum256(raw) != s.digest {
		return false
	}
	now, e := os.Lstat(s.cfg.GuardDirectory)
	root, q := s.guard.Stat(".")
	return e == nil && q == nil && now.Mode().Perm() == 0700 && now.IsDir() && os.SameFile(now, root)
}

func (s *handoffScope) lock() (*os.File, error) {
	dir, e := lockMCPProtectedRoot(s.guard)
	if e != nil {
		return nil, fail("tls_handoff_busy")
	}
	if !s.current() {
		dir.Close()
		return nil, fail("tls_handoff_configuration")
	}
	return dir, nil
}

func (s *handoffScope) receiptName() string {
	if s.generation == 2 {
		return "certificate-handoff-second.json"
	}
	return handoffReceiptFile
}

func (s *handoffScope) record() (handoffRecord, error) {
	return s.namedRecord(s.receiptName())
}

func (s *handoffScope) namedRecord(name string) (handoffRecord, error) {
	var x handoffRecord
	raw, e := localRead(s.guard, name, 1024)
	if e != nil || raw == nil {
		return x, e
	}
	keys := map[string]bool{"site": true, "before": true, "after": true, "scope": true}
	if name == s.pendingName() {
		keys["until"], keys["closed"] = true, true
	}
	if strictObject(raw, keys, &x) != nil || x.Site != s.cfg.SiteOrigin || x.Scope != s.recordScope() ||
		!frontendHex(x.Before, 32) || !frontendHex(x.After, 32) || x.Before == x.After {
		return handoffRecord{}, fail("tls_handoff_guard_invalid")
	}
	return x, nil
}

func (s *handoffScope) recordScope() string {
	if s.cfg.Version >= 2 {
		return hex.EncodeToString(s.digest[:])
	}
	return ""
}

func (s *handoffScope) store(dir *os.File) error {
	return s.storeNamed(dir, s.receiptName())
}

func (s *handoffScope) storeNamed(dir *os.File, name string) error {
	return s.writeRecord(dir, name, handoffRecord{Site: s.cfg.SiteOrigin, Before: s.cfg.Previous, After: s.cfg.Next, Scope: s.recordScope()})
}

func (s *handoffScope) writeRecord(dir *os.File, name string, entry handoffRecord) error {
	raw, _ := json.Marshal(entry)
	temp := ".certificate-handoff-" + NewID()
	f, e := s.guard.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return fail("tls_handoff_guard_write")
	}
	defer s.guard.Remove(temp)
	defer f.Close()
	if _, e = f.Write(raw); e != nil || f.Sync() != nil || f.Close() != nil || !s.current() || s.guard.Rename(temp, name) != nil || dir.Sync() != nil {
		return fail("tls_handoff_guard_unknown")
	}
	return nil
}

func (s *handoffScope) leaf(raw []byte) (string, error) {
	u, _ := managementorigin.Parse(s.cfg.SiteOrigin)
	_, k, chain, e := managementTLSMaterial(raw, u.Hostname())
	clear(k)
	if e != nil || len(chain) == 0 || bytes.Equal(chain[0].RawSubjectPublicKeyInfo, s.transportSPKI) {
		return "", fail("tls_handoff_candidate")
	}
	return handoffCertSum(chain[0].Raw), nil
}

func (s *handoffScope) fromDisk() (string, error) {
	raw, e := readLocalPrivateInput(s.cfg.SiteInput, handoffLimit)
	defer clear(raw)
	if e != nil {
		return "", e
	}
	return s.leaf(raw)
}

func (s *handoffScope) confirmService(ctx context.Context, digest string) error {
	if s.confirmPublic != nil {
		return s.confirmPublic(ctx, digest)
	}
	return ConfirmLoopbackManagementTLS(ctx, s.cfg.SiteOrigin, s.cfg.SiteInput, digest)
}

func (s *handoffScope) ready(ctx context.Context) (bool, error) {
	r, e := s.record()
	if e != nil {
		return false, e
	}
	leaf, e := s.fromDisk()
	if e != nil || leaf != s.cfg.Previous || (r.After != "" && r.After != s.cfg.Previous) {
		return false, e
	}
	return s.confirmService(ctx, s.cfg.Previous) == nil, nil
}

func (s *handoffScope) report(ctx context.Context) handoffReceipt {
	r := handoffReceipt{s.cfg.Previous, s.cfg.Next, "unconfirmed"}
	ready, e := s.ready(ctx)
	if e == nil && ready {
		r.Phase = "ready"
		return r
	}
	floor, e := s.record()
	if e == nil && floor.Before == s.cfg.Previous && floor.After == s.cfg.Next &&
		ConfirmLoopbackManagementTLS(ctx, s.cfg.SiteOrigin, s.cfg.SiteInput, s.cfg.Next) == nil {
		r.Phase = "live-confirmed"
	}
	return r
}

func handoffJSON(w http.ResponseWriter, r handoffReceipt) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(r)
}

func (s *handoffScope) handler(out http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.URL.Path != s.wirePath() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Host != s.cfg.Endpoint[len("https://"):] {
		out.WriteHeader(http.StatusNotFound)
		return
	}
	guard, e := s.lock()
	if e != nil {
		out.WriteHeader(http.StatusConflict)
		return
	}
	defer guard.Close()
	if s.cfg.Version >= 2 {
		s.handlePublicRenewal(out, r, guard)
		return
	}
	if r.Method == "GET" && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		handoffJSON(out, s.report(r.Context()))
		return
	}
	if r.Method != "POST" || r.ContentLength <= 0 || r.ContentLength > handoffLimit ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) != 0 {
		out.WriteHeader(http.StatusBadRequest)
		return
	}
	ready, e := s.ready(r.Context())
	if e != nil || !ready {
		out.WriteHeader(http.StatusConflict)
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(out, r.Body, handoffLimit))
	defer clear(raw)
	if e != nil || int64(len(raw)) != r.ContentLength || r.Context().Err() != nil || !s.current() {
		out.WriteHeader(http.StatusBadRequest)
		return
	}
	next, e := s.leaf(raw)
	if e != nil || next != s.cfg.Next {
		out.WriteHeader(http.StatusConflict)
		return
	}
	// Persist the guard only after validating the matching key, trust chain,
	// expiry and predecessor, but before the first change to the live input.
	// A rejected older candidate cannot replace the receiver's durable floor.
	recording := false
	staged, e := stageManagementTLS(s.cfg.SiteOrigin, s.cfg.SiteInput, "", s.cfg.Previous, "", false, raw, false, func(_ [32]byte) bool {
		if !s.current() || r.Context().Err() != nil {
			return false
		}
		recording = true
		return s.store(guard) == nil
	})
	if e != nil || staged != s.cfg.Next {
		phase := "rejected"
		if recording {
			phase = "unconfirmed"
		}
		handoffJSON(out, handoffReceipt{s.cfg.Previous, s.cfg.Next, phase})
		return
	}
	handoffJSON(out, handoffReceipt{s.cfg.Previous, s.cfg.Next, "staged"})
}

func ServeTLSHandoff(ctx context.Context, profile string) error {
	if ctx == nil || ctx.Err() != nil {
		return fail("tls_handoff_configuration")
	}
	s, e := openHandoff(profile, true)
	if e != nil {
		return e
	}
	defer s.guard.Close()
	l, e := net.Listen("tcp4", s.cfg.Bind)
	if e != nil {
		return fail("tls_handoff_listen")
	}
	defer l.Close()
	return s.serveHandoffListener(ctx, l, false)
}

func (s *handoffScope) serveHandoffListener(ctx context.Context, l net.Listener, managed bool) error {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	r := &http.Server{ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 4096, Protocols: protocols, TLSConfig: s.tls, Handler: http.HandlerFunc(s.handler), ErrorLog: log.New(io.Discard, "", 0)}
	if managed {
		r.BaseContext = func(net.Listener) context.Context { return ctx }
	}
	r.SetKeepAlivesEnabled(false)
	stop := context.AfterFunc(ctx, func() {
		work, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		_ = r.Shutdown(work)
	})
	defer stop()
	if e := r.ServeTLS(l, "", ""); e != nil && !errors.Is(e, http.ErrServerClosed) {
		return fail("tls_handoff_listen")
	}
	// Shutdown stops accepts before waiting for active handlers. Do not
	// release the guarded root until any accepted request is drained.
	work, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if r.Shutdown(work) != nil {
		return fail("tls_handoff_shutdown_unknown")
	}
	return nil
}

func (s *handoffScope) request(ctx context.Context, c *http.Client, body []byte) (handoffReceipt, error) {
	if s.peerCurrent != nil && !s.peerCurrent(s.cfg.Bind) {
		return handoffReceipt{}, fail("tls_handoff_peer_unconfirmed")
	}
	method := "GET"
	if body != nil {
		method = "POST"
	}
	q, e := http.NewRequestWithContext(ctx, method, s.cfg.Endpoint+s.wirePath(), bytes.NewReader(body))
	if e != nil {
		return handoffReceipt{}, e
	}
	q.GetBody = nil // Never resend an invocation, even after a transport error.
	if s.cfg.Version >= 2 {
		q.Header.Set("Happy-Renewal-Grant", s.cfg.Grant)
		q.Header.Set("Happy-Leaf", s.cfg.Next)
		if s.cfg.Version == 3 {
			q.Header.Set("Happy-Previous-Leaf", s.cfg.Previous)
			q.Header.Set("Happy-Renewal-Generation", strconv.Itoa(int(s.generation)))
		}
	}
	if body != nil {
		if s.cfg.Version >= 2 {
			q.Header.Set("Content-Type", "application/pem-certificate-chain")
		} else {
			q.Header.Set("Content-Type", "application/json")
		}
		q.Header.Set("Expect", "100-continue")
	}
	res, e := c.Do(q)
	if e != nil {
		return handoffReceipt{}, fail("tls_handoff_peer_unconfirmed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "" || res.Header.Get("Content-Type") != "application/json" {
		return handoffReceipt{}, fail("tls_handoff_peer_unconfirmed")
	}
	var v handoffReceipt
	raw, e := io.ReadAll(io.LimitReader(res.Body, 1025))
	if e != nil || len(raw) > 1024 || strictObject(raw, map[string]bool{"before": true, "after": true, "phase": true}, &v) != nil ||
		v.Before != s.cfg.Previous || v.After != s.cfg.Next {
		return handoffReceipt{}, fail("tls_handoff_peer_unconfirmed")
	}
	return v, nil
}

// ClientTLSHandoff returns public output only. Send makes at most one POST;
// status is strictly read-only and never reads candidate material.
func ClientTLSHandoff(ctx context.Context, profile, candidate string, send bool) (string, string, error) {
	bad := fail("tls_handoff_configuration")
	if ctx == nil || ctx.Err() != nil || send != handoffFile(candidate) {
		return "", "", bad
	}
	s, e := openHandoff(profile, false)
	if e != nil {
		return "", "", e
	}
	defer s.guard.Close()
	if s.cfg.Version != 1 {
		return "", "", bad
	}
	client, closeClient := s.client()
	defer closeClient()
	intent, e := s.lock()
	if e != nil {
		return "", "", e
	}
	defer intent.Close()
	seen, e := s.record()
	if e != nil {
		return "", "", e
	}
	// A local intent is already spent, regardless of what the receiver knows.
	// Check it before dialing or reading the candidate. Only a fresh receipt
	// for this exact generation can promote spent to live-confirmed.
	conflict := seen.After != "" && seen.After != s.cfg.Previous
	spentHere := conflict && seen.Before == s.cfg.Previous && seen.After == s.cfg.Next
	if conflict && send {
		return "", "", fail("tls_handoff_replay_or_stale")
	}
	if conflict && !spentHere {
		return "unconfirmed", s.cfg.Next, nil
	}
	v, e := s.request(ctx, client, nil)
	if spentHere && (e != nil || v.Phase != "live-confirmed") {
		return "unconfirmed", s.cfg.Next, nil
	}
	if e != nil {
		return "", "", e
	}
	if !send {
		switch v.Phase {
		case "ready", "unconfirmed", "live-confirmed":
			return v.Phase, v.After, nil
		}
		return "", "", fail("tls_handoff_peer_unconfirmed")
	}
	if v.Phase != "ready" {
		return "", "", fail("tls_handoff_replay_or_stale")
	}
	raw, e := readLocalPrivateInput(candidate, handoffLimit)
	defer clear(raw)
	if e != nil {
		return "", "", fail("tls_handoff_candidate")
	}
	leaf, e := s.leaf(raw)
	if e != nil || leaf != s.cfg.Next {
		return "", "", fail("tls_handoff_candidate")
	}
	if e = s.store(intent); e != nil {
		return "", "", e
	}
	v, e = s.request(ctx, client, raw)
	if e == nil && v.Phase == "rejected" {
		return "", "", fail("tls_handoff_rejected")
	}
	if e != nil || v.Phase != "staged" {
		return "", "", fail("tls_handoff_unconfirmed_check_status")
	}
	return v.Phase, v.After, nil
}

func (s *handoffScope) client() (*http.Client, func()) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	u, _ := managementorigin.Parse(s.cfg.Endpoint)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	tr := &http.Transport{DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
		if addr != u.Host {
			return nil, fail("tls_handoff_configuration")
		}
		return dialer.DialContext(c, "tcp4", s.cfg.Bind)
	}, TLSClientConfig: s.tls, TLSHandshakeTimeout: 3 * time.Second, DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 4096, ExpectContinueTimeout: time.Second, Protocols: protocols}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	return client, tr.CloseIdleConnections
}
