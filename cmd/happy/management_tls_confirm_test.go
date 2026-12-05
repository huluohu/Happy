package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestTLSConfirmNeedsFreshExactNamedPeer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "management-tls.json")
	ca := reloadCA(t, 1)
	old, oldDigest := ca.material(t, 2, time.Now().Add(time.Hour))
	next, nextDigest := ca.material(t, 3, time.Now().Add(2*time.Hour))
	foreign, _ := reloadCA(t, 1).material(t, 4, time.Now().Add(3*time.Hour))
	pair := func(raw []byte) *tls.Certificate {
		t.Helper()
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		p, err := tls.X509KeyPair([]byte(m["certificatePEM"]), []byte(m["privateKeyPEM"]))
		if err != nil {
			t.Fatal(err)
		}
		return &p
	}
	if err := os.WriteFile(path, next, 0600); err != nil {
		t.Fatal(err)
	}
	var certificate atomic.Pointer[tls.Certificate]
	certificate.Store(pair(old))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var seen atomic.Int32
	sn := make(chan string, 8)
	done := make(chan struct{})
	defer func() { ln.Close(); <-done }()
	go func() {
		defer close(done)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			seen.Add(1)
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			server := tls.Server(c, &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				sn <- h.ServerName
				return certificate.Load(), nil
			}})
			_ = server.Handshake()
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	check := func(host string, digest [32]byte, wantCode string) {
		t.Helper()
		var out bytes.Buffer
		err := runTLSConfirm(t.Context(), []string{"--origin=https://" + host + ":" + port, "--input=" + path,
			"--expect-leaf-sha256=" + hex.EncodeToString(digest[:])}, &out)
		if wantCode != "" {
			if err == nil || err.Error() != wantCode || out.Len() != 0 {
				t.Fatalf("wanted %s with no receipt, got %v %q", wantCode, err, out.String())
			}
		} else if err != nil || out.String() != "live-leaf-confirmed "+hex.EncodeToString(digest[:])+"\n" {
			t.Fatalf("confirmation failed: %v %q", err, out.String())
		}
	}
	check("localhost", oldDigest, "tls_confirm_snapshot_mismatch")
	check("wrong.test", nextDigest, "tls_confirm_input")
	if seen.Load() != 0 {
		t.Fatal("invalid snapshots reached the listener")
	}
	check("localhost", nextDigest, "tls_confirm_leaf_mismatch")
	certificate.Store(pair(foreign))
	check("localhost", nextDigest, "tls_confirm_handshake")
	certificate.Store(pair(next))
	check("localhost", nextDigest, "")
	caPath := filepath.Join(dir, "approved-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	origin := "--origin=https://localhost:" + port
	fingerprint := "--expect-leaf-sha256=" + hex.EncodeToString(nextDigest[:])
	public := "--trust-ca=" + caPath
	publicCheck := func(want string, extras ...string) {
		t.Helper()
		var out bytes.Buffer
		err := runTLSConfirm(t.Context(), append([]string{origin, fingerprint, public}, extras...), &out)
		if want == "" {
			if err != nil || out.String() != "live-leaf-confirmed "+hex.EncodeToString(nextDigest[:])+"\n" {
				t.Fatalf("public CA check: %q %v", out.String(), err)
			}
		} else if err == nil || err.Error() != want || out.Len() != 0 {
			t.Fatalf("wanted %s, got %q %v", want, out.String(), err)
		}
	}
	publicCheck("tls_confirm_usage", "--input="+path)
	if err := os.WriteFile(caPath, append(bytes.Clone(caPEM), next...), 0600); err != nil {
		t.Fatal(err)
	}
	publicCheck("tls_confirm_input")
	if seen.Load() != 3 {
		t.Fatal("ambiguous or invalid CA input reached listener")
	}
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	certificate.Store(pair(old))
	publicCheck("tls_confirm_leaf_mismatch")
	certificate.Store(pair(foreign))
	publicCheck("tls_confirm_handshake")
	certificate.Store(pair(next))
	publicCheck("")

	for range 6 {
		select {
		case name := <-sn:
			if name != "localhost" {
				t.Fatalf("wrong SNI: %s", name)
			}
		case <-time.After(time.Second):
			t.Fatal("no client hello")
		}
	}
	if seen.Load() != 6 {
		t.Fatal("expected a separate connection for every approved attempt")
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, next) {
		t.Fatal("read-only confirmation modified input")
	}
}
