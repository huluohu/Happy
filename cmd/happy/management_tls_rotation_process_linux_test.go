//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeScheduledTLSRotationServesApprovedLeaf(t *testing.T) {
	testNativeScheduledTLSRotation(t, false, false)
}

func TestNativeScheduledTLSRotationFromPublicPEM(t *testing.T) {
	testNativeScheduledTLSRotation(t, true, false)
}

func TestNativeScheduledTLSRotationRecoversWhenApprovedPublicChainIsRestored(t *testing.T) {
	testNativeScheduledTLSRotation(t, true, true)
}

func testNativeScheduledTLSRotation(t *testing.T, publicOnly, repairCandidate bool) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := reloadCA(t, 1)
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	lifetime := 25 * time.Second
	if repairCandidate {
		lifetime = 34 * time.Second
	}
	initial, old := ca.materialWithKey(t, 2, now.Add(lifetime), key)
	replacement, fresh := ca.material(t, 3, now.Add(time.Hour))
	active, candidate := filepath.Join(dir, "tls.json"), filepath.Join(dir, "approved.json")
	source := replacement
	candidateFlag := "--management-tls-rotation-candidate="
	if publicOnly {
		replacement, fresh = ca.materialWithKey(t, 3, now.Add(time.Hour), key)
		var only struct{ CertificatePEM string }
		if err := json.Unmarshal(replacement, &only); err != nil || only.CertificatePEM == "" {
			t.Fatal("missing public fixture chain")
		}
		source = []byte(only.CertificatePEM)
		candidateFlag = "--management-tls-rotation-public-chain="
	}
	initialSource := source
	if repairCandidate {
		// Real chain signed by the same CA and using the right site key,
		// but not the certificate fingerprint the operator approved.
		other, _ := ca.materialWithKey(t, 4, now.Add(2*time.Hour), key)
		var only struct{ CertificatePEM string }
		if err := json.Unmarshal(other, &only); err != nil || only.CertificatePEM == "" {
			t.Fatal("missing wrong-fingerprint fixture chain")
		}
		initialSource = []byte(only.CertificatePEM)
	}
	for path, raw := range map[string][]byte{active: initial, candidate: initialSource} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := ln.Addr().String()
	ln.Close()
	_, port, _ := net.SplitHostPort(bind)
	origin := "https://localhost:" + port
	args := []string{"--data=" + dir, "--listen=" + bind, "--management-origin=" + origin,
		"--management-tls-input=" + active, "--management-tls-reload",
		candidateFlag + candidate,
		"--management-tls-rotation-current-sha256=" + hex.EncodeToString(old[:]),
		"--management-tls-rotation-next-sha256=" + hex.EncodeToString(fresh[:])}
	root := x509.NewCertPool()
	root.AddCert(ca.cert)
	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: root, ServerName: "localhost"},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	poll := func(want [32]byte, deadline time.Time) bool {
		for time.Now().Before(deadline) {
			res, e := client.Get(origin + "/health/ready")
			if e == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.TLS != nil && !res.TLS.DidResume && res.StatusCode == 200 &&
					len(res.TLS.PeerCertificates) != 0 && sha256.Sum256(res.TLS.PeerCertificates[0].Raw) == want {
					return true
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}
	for i := range 2 {
		func() {
			budget := 18 * time.Second
			if repairCandidate {
				budget = 35 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if binary := os.Getenv("HAPPY_TLS_RELOAD_WITNESS_BINARY"); binary != "" {
				cmd = exec.CommandContext(ctx, binary, args...)
			}
			log, err := os.Create(filepath.Join(t.TempDir(), "witness.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			defer func() {
				_ = cmd.Process.Signal(os.Interrupt)
				<-done
				if t.Failed() {
					raw, _ := os.ReadFile(log.Name())
					t.Log(string(raw))
				}
			}()
			if i == 0 && !poll(old, time.Now().Add(4*time.Second)) {
				t.Fatal("old certificate not first visible on wire")
			}
			if i == 0 && repairCandidate {
				rejected := false
				for deadline := time.Now().Add(13 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
					logs, err := os.ReadFile(log.Name())
					if err == nil && bytes.Contains(logs, []byte("management_tls_rotation_not_staged")) {
						rejected = true
						break
					}
				}
				if !rejected || !poll(old, time.Now().Add(time.Second)) {
					t.Fatal("wrong candidate was not refused while the original leaf kept serving")
				}
				if got, err := os.ReadFile(active); err != nil || !bytes.Equal(got, initial) {
					t.Fatal("wrong candidate touched active private input", err)
				}
				fixed := filepath.Join(dir, "corrected-chain.pem")
				if err := os.WriteFile(fixed, source, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(fixed, candidate); err != nil {
					t.Fatal(err)
				}
				t.Log("wrong same-key chain left the old leaf and disk untouched; restored the exact approved public chain without restarting Happy")
			}
			if !poll(fresh, time.Now().Add(13*time.Second)) {
				t.Fatal("scheduled replacement was not served on a fresh TLS connection")
			}
			if got, err := os.ReadFile(active); err != nil || !bytes.Equal(got, replacement) {
				t.Fatalf("live replacement not durable: %v", err)
			}
		}()
		if i == 0 {
			if err := os.Remove(candidate); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Log("old leaf then approved replacement on fresh trusted TLS connections; restart keeps the replacement with the staged file gone")
}
