//go:build linux

package core

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeACMEMapInterruptedPublicationKeepsPinnedConsumerPair(t *testing.T) {
	const host = "business.test"
	base := t.TempDir()
	private, target := filepath.Join(base, "input"), filepath.Join(base, "output")
	for _, dir := range []string{private, target} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(private, "tls.json")
	now := time.Now()
	caPEM, _, ca, caKey := frontendFileTestMaterial(t, now, 301, 12*time.Hour, "", nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	active := &ManagementTLS{}
	setInput := func(serial int64, lifetime time.Duration) string {
		t.Helper()
		cert, key, leaf, _ := frontendFileTestMaterial(t, now, serial, lifetime, host, ca, caKey)
		raw, err := json.Marshal(map[string]string{"certificatePEM": string(append(cert, caPEM...)), "privateKeyPEM": string(key)})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(source, raw, 0600); err != nil {
			t.Fatal(err)
		}
		active.mu.Lock()
		active.last, active.leaf, active.expiry = sha256.Sum256(raw), sha256.Sum256(leaf.Raw), leaf.NotAfter
		active.mu.Unlock()
		return certificateHash(leaf.Raw)
	}
	readIndex := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(target, "current.json"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	verifyHeldConsumer := func(raw []byte, want string) {
		t.Helper()
		var index nativeACMEMapIndex
		if err := json.Unmarshal(raw, &index); err != nil || index.Version != 1 || index.Host != host ||
			index.Leaf != want || index.Pair != "pair-"+want {
			t.Fatalf("bad immutable consumer index: %s, %v", raw, err)
		}
		folder := filepath.Join(target, index.Pair)
		pair, err := tls.LoadX509KeyPair(filepath.Join(folder, "fullchain.pem"), filepath.Join(folder, "privkey.pem"))
		if err != nil {
			t.Fatal(err)
		}
		serverWire, clientWire := net.Pipe()
		defer serverWire.Close()
		defer clientWire.Close()
		deadline := time.Now().Add(3 * time.Second)
		_ = serverWire.SetDeadline(deadline)
		_ = clientWire.SetDeadline(deadline)
		server := tls.Server(serverWire, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		client := tls.Client(clientWire, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		done := make(chan error, 1)
		go func() { done <- server.Handshake() }()
		if err = client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; err != nil {
			t.Fatal(err)
		}
		if got := certificateHash(client.ConnectionState().PeerCertificates[0].Raw); got != want {
			t.Fatalf("consumer served wrong leaf: %s, want %s", got, want)
		}
	}
	oldLeaf := setInput(302, time.Hour)
	allow := func() bool { return true }
	if err := publishNativeACMEPair(t.Context(), target, source, host, oldLeaf, active, allow); err != nil {
		t.Fatal(err)
	}
	oldIndex := readIndex()
	verifyHeldConsumer(oldIndex, oldLeaf)

	nextLeaf := setInput(303, 2*time.Hour)
	checks := 0
	err := publishNativeACMEPair(t.Context(), target, source, host, oldLeaf, active, func() bool {
		checks++
		return checks == 1
	})
	if err == nil || checks != 2 || !bytes.Equal(readIndex(), oldIndex) {
		t.Fatalf("revocation at commit published or skipped the authority fence, err=%v checks=%d", err, checks)
	}
	verifyHeldConsumer(readIndex(), oldLeaf)
	generation := filepath.Join(target, "pair-"+nextLeaf)
	before, err := os.Stat(generation)
	if err != nil || mappedFixtureGenerations(target) != 2 {
		t.Fatalf("expected one complete inactive generation after commit refusal: %v", err)
	}

	if err := publishNativeACMEPair(t.Context(), target, source, host, oldLeaf, active, allow); err != nil {
		t.Fatal("authorized retry should reuse the staged generation:", err)
	}
	after, err := os.Stat(generation)
	if err != nil || !os.SameFile(before, after) || mappedFixtureGenerations(target) != 2 {
		t.Fatalf("retry did not reuse the staged generation: %v", err)
	}
	verifyHeldConsumer(readIndex(), nextLeaf)
	verifyHeldConsumer(oldIndex, oldLeaf)
}
