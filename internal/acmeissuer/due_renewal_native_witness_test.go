package acmeissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// This optional fixture bridges an actually issued synthetic certificate to
// the real Happy binary. The optional public mode knows an approved digest
// before startup and only delivers public PEM to the running process.
func newNativeRenewalWitness(t *testing.T, binary string, old Result, oldKey crypto.Signer, approved string) func(Result, crypto.Signer) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	active, candidate := filepath.Join(dir, "active.json"), filepath.Join(dir, "candidate.json")
	write := func(path string, r Result, key crypto.Signer) {
		t.Helper()
		var cert bytes.Buffer
		for _, der := range r.Chain {
			if err := pem.Encode(&cert, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
				t.Fatal(err)
			}
		}
		if key == nil {
			if err := os.WriteFile(path, cert.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			return
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(keyDER)
		raw, err := json.Marshal(map[string]string{
			"certificatePEM": cert.String(),
			"privateKeyPEM":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(active, old, oldKey)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := ln.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	_ = ln.Close()
	origin := "https://owned.test:" + port
	log, err := os.Create(filepath.Join(t.TempDir(), "happy-managed-witness.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 19*time.Second)
	t.Cleanup(cancel)
	args := []string{"--data=" + dir, "--listen=" + bind, "--management-origin=" + origin,
		"--management-tls-input=" + active, "--management-tls-reload"}
	if approved != "" {
		args = append(args, "--management-tls-rotation-public-chain="+candidate,
			"--management-tls-rotation-current-sha256="+old.Fingerprint,
			"--management-tls-rotation-next-sha256="+approved)
	}
	proc := exec.CommandContext(ctx, binary, args...)
	proc.Stdout, proc.Stderr = log, log
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	t.Cleanup(func() {
		_ = proc.Process.Signal(os.Interrupt)
		<-done
		if t.Failed() {
			raw, _ := os.ReadFile(log.Name())
			t.Log(string(raw))
		}
	})
	confirm := func(fingerprint string, within time.Duration) {
		t.Helper()
		var err error
		for end := time.Now().Add(within); time.Now().Before(end); {
			checkCtx, stop := context.WithTimeout(ctx, time.Second)
			var out []byte
			out, err = exec.CommandContext(checkCtx, binary, "tls-confirm", "--origin="+origin,
				"--input="+active, "--expect-leaf-sha256="+fingerprint).CombinedOutput()
			stop()
			if err == nil && bytes.Contains(out, []byte("live-leaf-confirmed "+fingerprint)) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("native fresh TLS witness did not see expected leaf: %v", err)
	}
	confirm(old.Fingerprint, 4*time.Second)
	return func(next Result, key crypto.Signer) {
		t.Helper()
		if approved != "" {
			write(candidate, next, nil)
			confirm(next.Fingerprint, 12*time.Second)
			t.Logf("real Happy management %s automatically served renewed leaf from public PEM; no deploy command", bind)
			return
		}
		write(candidate, next, key)
		out, err := exec.CommandContext(ctx, binary, "tls-deploy", "--origin="+origin, "--input="+active,
			"--candidate="+candidate, "--expect-leaf-sha256="+old.Fingerprint).CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("staged-not-confirmed "+next.Fingerprint)) {
			t.Fatalf("native operator deployment: %v %s", err, out)
		}
		confirm(next.Fingerprint, 12*time.Second)
		t.Logf("real Happy management %s served renewed leaf on fresh TLS after explicit fixture deployment", bind)
	}
}
