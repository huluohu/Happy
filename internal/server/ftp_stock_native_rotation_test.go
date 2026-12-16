package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/ftpservice"
)

// This optional Linux witness uses a real native Happy binary and an
// independent stock client, bound to a fixture loopback control/passive pair.
func TestNativeStockExplicitFTPSRetainsAccountFilesAfterApprovedRotation(t *testing.T) {
	binary, curl := os.Getenv("HAPPY_FTPS_WITNESS_BINARY"), os.Getenv("HAPPY_TEST_STOCK_CURL")
	if binary == "" || curl == "" {
		t.Skip("set HAPPY_FTPS_WITNESS_BINARY and HAPPY_TEST_STOCK_CURL to absolute executable paths")
	}
	if !filepath.IsAbs(binary) || !filepath.IsAbs(curl) {
		t.Fatal("native Happy and stock curl require absolute paths")
	}
	// Reuse only the owned HTTPS process and enrolled-owner login fixture.
	// FTPS credential writes require a separately configured password policy.
	private := t.TempDir()
	policy := filepath.Join(private, "password-policy.json")
	if err := os.WriteFile(policy, []byte(syntheticServerPolicy), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HAPPY_FTPS_NATIVE_EXEC", binary)
	t.Setenv("HAPPY_FTPS_NATIVE_POLICY", policy)
	launcher := filepath.Join(private, "start-ftps-fixture")
	if err := os.WriteFile(launcher, []byte("#!/bin/sh\nexec \"$HAPPY_FTPS_NATIVE_EXEC\" \"--password-policy=$HAPPY_FTPS_NATIVE_POLICY\" \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	f := nativeDLNAPlayerFixture(t, launcher)
	const host = "native-ftps.test"
	primaryCA, primaryCert, primaryKey := stockFTPSTestMaterial(t, host, 1)
	defer clear(primaryKey)
	nextCA, nextCert, nextKey := stockFTPSTestMaterial(t, host, 3)
	defer clear(nextKey)
	post := func(path string, in, out any, want int) {
		t.Helper()
		res := f.json(t, path, in)
		if res.status != want {
			var problem struct{ Code string }
			_ = json.Unmarshal(res.body, &problem)
			t.Fatalf("%s: got %d want %d code=%s", path, res.status, want, problem.Code)
		}
		if out != nil {
			if err := json.Unmarshal(res.body, out); err != nil {
				t.Fatal(path, err)
			}
		}
	}
	approve := func(path string, p core.FTPReview) {
		t.Helper()
		post(path, map[string]any{"planId": p.ID, "digest": p.Digest, "key": core.NewID(), "confirm": true}, nil, 200)
	}
	type ref struct{ ID string }
	addCertificate := func(name string, cert []byte) {
		t.Helper()
		var review ref
		post("/api/certificates/preview", map[string]any{"name": name, "pem": string(cert), "enabled": true}, &review, 200)
		post("/api/execute", map[string]any{"planId": review.ID, "key": core.NewID(), "confirm": true}, nil, 200)
	}
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := control.Addr().String()
	passive := netip.MustParseAddrPort(ftpHTTPPort(t)).Port()
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(address).Port()
	const service = "native-explicit-ftps"
	prepare := func(version uint64, label string, key []byte, users []core.BusinessAuthUserInput) core.FTPReview {
		t.Helper()
		var credentials, material ref
		post("/api/ftp/stage-credentials", map[string]any{"name": service, "users": users}, &credentials, 200)
		var state struct{ Version uint64 }
		r := f.call(t, "GET", "/api/state", nil, "")
		if r.status != 200 || json.Unmarshal(r.body, &state) != nil {
			t.Fatal("owner state unavailable")
		}
		post("/api/ftp/stage-tls", map[string]any{"name": service, "certificate": label, "version": state.Version, "keyPEM": string(key)}, &material, 200)
		var review core.FTPReview
		post("/api/ftp/preview", core.FTPDraft{
			Name: service, Version: version, Certificate: label, AuthStageID: credentials.ID, MaterialID: material.ID,
			Config: ftpservice.Config{ControlListen: address, PassiveFirst: int(passive), PassiveLast: int(passive), AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}},
		}, &review, 200)
		if review.Record.Certificate != label || review.Record.Config.ImplicitTLS {
			t.Fatal("owner approval did not pin the explicit FTPS and certificate choice")
		}
		return review
	}
	firstUsers := []core.BusinessAuthUserInput{
		{Username: "alice", Password: "indigo quartz lantern fern seven"},
		{Username: "bob", Password: "chestnut orchard willow flare nine"},
	}
	nextUsers := []core.BusinessAuthUserInput{
		{Username: "alice", Password: "spruce sundial blossom mint eight"},
		{Username: "bob", Password: "lagoon meadow juniper maple six"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	url := fmt.Sprintf("ftp://%s:%d/", host, port)
	run := func(user core.BusinessAuthUserInput, trust string, wantExit int, name string, body []byte, quotes ...string) []byte {
		t.Helper()
		args := []string{"-q", "--silent", "--show-error", "--noproxy", "*", "--proto", "=ftp", "--ssl-reqd",
			"--tlsv1.3", "--tls-max", "1.3", "--cacert", trust, "--resolve", fmt.Sprintf("%s:%d:127.0.0.1", host, port),
			"--max-time", "5", "--user", user.Username + ":" + user.Password}
		if body != nil {
			args = append(args, "--upload-file", "-")
		}
		for _, quote := range quotes {
			args = append(args, "--quote", quote)
		}
		if wantExit < 0 {
			args = append(args, "--write-out", "%{response_code}")
		}
		cmd := exec.CommandContext(ctx, curl, append(args, url+name)...)
		cmd.Stdin = bytes.NewReader(body)
		var diagnostic bytes.Buffer
		cmd.Stderr = &diagnostic
		out, err := cmd.Output()
		var exited *exec.ExitError
		if wantExit < 0 {
			if ctx.Err() != nil || !errors.As(err, &exited) || string(out) != "550" {
				t.Fatalf("stock curl did not observe rejected declared STOR (550): %v, %q, %s", err, out, diagnostic.String())
			}
			return nil
		}
		if ctx.Err() != nil || (wantExit == 0 && err != nil) ||
			(wantExit != 0 && (!errors.As(err, &exited) || exited.ExitCode() != wantExit || len(out) != 0)) {
			t.Fatalf("stock curl expected exit %d: %v, %s", wantExit, err, diagnostic.String())
		}
		return out
	}
	checkFiles := func(users []core.BusinessAuthUserInput, trust string, bodies [][]byte) {
		t.Helper()
		for i, user := range users {
			if got := run(user, trust, 0, "same-name.bin", nil); !bytes.Equal(got, bodies[i]) {
				t.Fatal("account scope changed or exact original bytes were not preserved")
			}
		}
	}
	assertClosed := func() {
		t.Helper()
		c, err := net.DialTimeout("tcp4", address, 250*time.Millisecond)
		if err == nil {
			c.Close()
			t.Fatal("private FTPS listener opened without the required approval")
		}
	}
	addCertificate("native-ftps-first", primaryCert)
	first := prepare(0, "native-ftps-first", primaryKey, firstUsers)
	assertClosed()
	approve("/api/ftp/execute", first)
	live := ftpHTTPWait(t, f, "listening")
	bodies := [][]byte{[]byte("Alice original\x00binary\r\n"), []byte("Bob different\x00binary\r\n")}
	for i, user := range firstUsers {
		run(user, primaryCA, 0, "same-name.bin", bodies[i])
	}
	checkFiles(firstUsers, primaryCA, bodies)
	// The external client explicitly declares the count immediately before
	// STOR. A normal TLS shutdown must not publish a short representation.
	run(firstUsers[0], primaryCA, -1, "same-name.bin", []byte("short"), "+ALLO 19")
	run(firstUsers[0], primaryCA, -1, "same-name.bin", []byte("too many bytes"), "+ALLO 2")
	checkFiles(firstUsers, primaryCA, bodies)
	run(firstUsers[0], primaryCA, 0, "length-checked.bin", []byte("verified"), "+ALLO 8")
	if got := run(firstUsers[0], primaryCA, 0, "length-checked.bin", nil); string(got) != "verified" {
		t.Fatal("stock curl did not read back the exact-length full upload")
	}
	t.Log("stock curl ALLO/STOR rejected short and long uploads without replacing either account's file; exact upload read back")
	var stop core.FTPReview
	post("/api/ftp/stop-preview", map[string]any{"name": service, "version": live.Version}, &stop, 200)
	approve("/api/ftp/execute", stop)
	stopped := ftpHTTPWait(t, f, "stopped")
	assertClosed()

	addCertificate("native-ftps-next", nextCert)
	next := prepare(stopped.Version, "native-ftps-next", nextKey, nextUsers)
	if next.Record.ResourceID != first.Record.ResourceID ||
		!slices.Equal(next.Record.Subjects, first.Record.Subjects) ||
		next.Record.LeafSHA256 == first.Record.LeafSHA256 {
		t.Fatal("rotation review did not preserve the exact original account custody with a different certificate")
	}
	assertClosed()
	approve("/api/ftp/execute", next)
	live = ftpHTTPWait(t, f, "listening")
	if live.Services[0].LeafSHA256 != next.Record.LeafSHA256 {
		t.Fatal("active FTPS differs from the approved leaf")
	}
	run(nextUsers[0], primaryCA, 60, "same-name.bin", nil) // rejected by old trust before account login
	for _, user := range firstUsers {
		run(user, nextCA, 67, "same-name.bin", nil) // new TLS succeeds; retired password does not
	}
	checkFiles(nextUsers, nextCA, bodies)
	t.Log("native explicit FTPS: rotated CA and both credentials; old trust/password denied; same names read original distinct account bytes")
	post("/api/ftp/stop-preview", map[string]any{"name": service, "version": live.Version}, &stop, 200)
	approve("/api/ftp/execute", stop)
	ftpHTTPWait(t, f, "stopped")
	assertClosed()
}

func stockFTPSTestMaterial(t *testing.T, host string, serial int64) (trust string, certificate, private []byte) {
	t.Helper()
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey, leafKey := makeKey(), makeKey()
	from, until := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	ca := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprintf("Owned FTPS fixture CA %d", serial)}, NotBefore: from, NotAfter: until,
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial + 1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	trust = filepath.Join(t.TempDir(), "trusted-ftps-ca.pem")
	if err := os.WriteFile(trust, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	certificate = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
	return trust, certificate, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
}
