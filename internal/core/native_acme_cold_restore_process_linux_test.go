//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func checkNativeACMEColdRestore(t *testing.T, ctx context.Context, binary, root, data, mapping, leaf string, shared *sharedNativeACMEWitness, roots *x509.CertPool) {
	t.Helper()
	before, err := os.ReadFile(filepath.Join(data, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	stageParent := filepath.Join(root, "stage-parent")
	if err = os.Mkdir(stageParent, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "app-backup.tar.gz")
	if out, err := exec.CommandContext(ctx, "tar", "--format=gnu", "-C", data, "-czf", archive, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if err = os.Chmod(archive, 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "python3", "../../docker/stage-cold-restore.py", archive, "--sha256", fmt.Sprintf("%x", sha256.Sum256(raw)), "--private-parent", stageParent)
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.HasPrefix(out, []byte("restore_stage_ready ")) {
		t.Fatal("state staging refused", err, string(out))
	}
	stateCopy := strings.TrimSpace(strings.TrimPrefix(string(out), "restore_stage_ready "))
	if filepath.Dir(stateCopy) != stageParent {
		t.Fatal("state staging emitted invalid location")
	}
	if restored, err := os.ReadFile(filepath.Join(stateCopy, "state.json")); err != nil || !bytes.Equal(restored, before) {
		t.Fatal("restored exact state mismatch", err)
	}

	// Mapping has its own operator-selected directory. Copy the separately
	// authorized current generation, not the recovery policy/account vault.
	restoredMap := filepath.Join(root, "consumer-restored")
	if err = os.Mkdir(restoredMap, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(restoredMap, "pair-"+leaf), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"current.json", filepath.Join("pair-"+leaf, "fullchain.pem"), filepath.Join("pair-"+leaf, "privkey.pem")} {
		body, err := os.ReadFile(filepath.Join(mapping, name))
		if err != nil {
			t.Fatal(err)
		}
		err = os.WriteFile(filepath.Join(restoredMap, name), body, 0600)
		clear(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	// No restored process may reach the old state or mapping by its old name.
	for _, old := range []string{data, mapping} {
		if err = os.Rename(old, old+".offline"); err != nil {
			t.Fatal(err)
		}
	}
	mapped := startMappedACMEConsumer(t, ctx, restoredMap, roots)
	wait := func(why string, check func() bool) {
		t.Helper()
		end := time.Now().Add(5 * time.Second)
		for time.Now().Before(end) {
			if check() {
				return
			}
			time.Sleep(75 * time.Millisecond)
		}
		t.Fatal(why)
	}
	wait("cold independent consumer did not serve restored renewed leaf", func() bool { return mapped() == leaf })
	pair, err := ResolveNativeACMEMappedPair(restoredMap, "owned.test")
	if err != nil || pair.LeafSHA256 != leaf {
		t.Fatal("restored output cannot be verified", err)
	}
	chain, err := os.ReadFile(pair.Fullchain)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(map[string]string{"certificatePEM": string(chain), "privateKeyPEM": string(key)})
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	tlsInput := filepath.Join(root, "restored-management-tls.json")
	if err = os.WriteFile(tlsInput, input, 0600); err != nil {
		t.Fatal(err)
	}
	clear(input)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(bind)
	origin := "https://owned.test:" + port
	// No ACME policy, mapping activation or private frontend profile is supplied.
	proc := exec.CommandContext(ctx, binary, "--data="+stateCopy, "--listen="+bind, "--management-origin="+origin,
		"--management-tls-input="+tlsInput, "--passkey-origin="+origin, "--passkey-rp-id=owned.test")
	log, err := os.CreateTemp(root, "restored-native-*.log")
	if err != nil {
		t.Fatal(err)
	}
	proc.Stdout, proc.Stderr = log, log
	if err = proc.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = proc.Process.Signal(os.Interrupt)
		_ = proc.Wait()
		_ = log.Close()
		if t.Failed() {
			data, _ := os.ReadFile(log.Name())
			t.Log(string(data))
		}
	}()

	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "owned.test", MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "tcp4", bind)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Jar: jar, Transport: transport, Timeout: 2 * time.Second}
	request := func(path string, body []byte) (int, []byte) {
		method := http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		tls := resp.TLS
		if tls == nil || tls.DidResume || len(tls.VerifiedChains) == 0 || len(tls.PeerCertificates) == 0 || certificateHash(tls.PeerCertificates[0].Raw) != leaf {
			t.Fatal("restored management TLS does not serve exact renewed leaf")
		}
		got, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, got
	}
	wait("cold-restored Happy did not expose secure password mode", func() bool {
		status, _ := request("/api/passkey/mode", nil)
		return status == http.StatusOK
	})
	if status, _ := request("/api/login", []byte(`{"username":"native-acme-owner","password":"synthetic native fixture credential for actual renewal"}`)); status != http.StatusOK {
		t.Fatalf("cold restored original owner sign-in refused: %d", status)
	}
	status, got := request("/api/state", nil)
	var snapshot struct {
		OwnerStamp        string `json:"ownerStamp"`
		SessionStamp      string `json:"sessionStamp"`
		CanManageAccounts bool   `json:"canManageAccounts"`
		Services          []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"services"`
	}
	decodeErr := json.Unmarshal(got, &snapshot)
	if status != http.StatusOK || decodeErr != nil || snapshot.OwnerStamp == "" ||
		snapshot.SessionStamp == "" || !snapshot.CanManageAccounts {
		t.Fatalf("restored management login was not the enrolled owner: %d %v", status, decodeErr)
	}
	rules := make(map[string]int)
	for _, service := range snapshot.Services {
		if service.Kind == "http" {
			rules[service.Name]++
		}
	}
	if len(rules) != 2 || rules["site-a-rule"] != 1 || rules["site-b-rule"] != 1 {
		t.Fatalf("restored owner cannot see both exact HTTP rules: %v", rules)
	}
	if c, err := net.DialTimeout("tcp4", shared.address, 300*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("cold restore silently reopened private frontend without readmission")
	}
	if mapped() != leaf {
		t.Fatal("restored independent consumer changed leaf after original owner login")
	}
	if original, err := os.ReadFile(filepath.Join(data+".offline", "state.json")); err != nil || !bytes.Equal(original, before) {
		t.Fatal("original stopped state changed", err)
	}
	t.Log("exact renewed leaf verified: staged Happy HTTPS owner and cold independent consumer; private frontend stayed off")
}
