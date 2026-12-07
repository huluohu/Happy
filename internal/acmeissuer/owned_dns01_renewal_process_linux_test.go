//go:build linux

package acmeissuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

func TestOwnedDNS01RenewalNativeProcess(t *testing.T) {
	bin := os.Getenv("HAPPY_DNS01_WITNESS_BIN")
	if bin == "" {
		t.Skip("exact native Happy renewal witness not requested")
	}
	for _, mode := range []string{"activated", "order_ack_lost", "wrong_leaf", "changed_policy"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			verifyOwnedDNS01Renewal(t, bin, mode)
		})
	}
}

func TestOwnedDNS01RollingRenewalNativeProcess(t *testing.T) {
	bin := os.Getenv("HAPPY_DNS01_WITNESS_BIN")
	if bin == "" {
		t.Skip("exact native Happy rolling DNS renewal witness not requested")
	}
	for _, mode := range []string{"rolling", "rolling-ack-lost", "rolling-retired-order", "rolling-orphan", "rolling-changed-ancestor", "rolling-replaced-ancestor"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			verifyOwnedDNS01Renewal(t, bin, mode)
		})
	}
}

func ownedDNS01WitnessJSON(t *testing.T, path string, data any) []byte {
	t.Helper()
	raw, e := json.Marshal(data)
	if e != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("could not write private fixture")
	}
	return raw
}

func ownedDNS01EnrollNative(t *testing.T, bin, root, data string) {
	t.Helper()
	const password = "disposable local certificate renewal witness"
	input, policy := filepath.Join(root, "enrollment.json"), filepath.Join(root, "password-policy.json")
	ownedDNS01WitnessJSON(t, input, map[string]string{"username": "fixture-owner", "displayName": "Fixture owner", "newPassword": password, "confirmPassword": password})
	ownedDNS01WitnessJSON(t, policy, map[string]any{"version": 1, "source": "synthetic fixture", "license": "CC0", "entries": []string{"blocked synthetic password"}})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--data", data, "--identity-action", "initialize", "--identity-input", input, "--password-policy", policy)
	stream, e := pty.Start(cmd)
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	defer cmd.Wait()
	var review struct {
		Plan struct{ ID string }
	}
	if e = json.NewDecoder(stream).Decode(&review); e != nil || review.Plan.ID == "" {
		t.Fatal("native enrollment did not return a plan", e)
	}
	if _, e = io.WriteString(stream, review.Plan.ID+"\n"); e != nil {
		t.Fatal(e)
	}
	_, _ = io.Copy(io.Discard, stream)
	if e = cmd.Wait(); e != nil {
		t.Fatal("native enrollment refused", e)
	}
}

func verifyOwnedDNS01Renewal(t *testing.T, bin, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 88*time.Second)
	defer cancel()
	rolling := strings.HasPrefix(mode, "rolling")
	d := newWireDNSFixture(t, "owned.test")
	f := fixture(t, NewBroker())
	f.mu.Lock()
	f.dns01, f.distinctOrders = d, true
	f.firstLifetime = 114 * time.Second // old leaf is visible for 16 seconds before its due window
	if rolling {
		f.secondLifetime = 105 * time.Second // another 10 seconds until the new leaf is due
	}
	if mode == "rolling-ack-lost" {
		f.failOrderAt = 3
	}
	if mode == "rolling-retired-order" {
		f.reuseOrderLocatorAt = 3
	}
	f.mu.Unlock()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	data := filepath.Join(root, "data")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	ownedDNS01EnrollNative(t, bin, root, data)
	certPEM := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	keyPEM := func(k *ecdsa.PrivateKey) string {
		der, e := x509.MarshalPKCS8PrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	leafPEM := keyPEM(key(t))
	profile := filepath.Join(root, "profile.json")
	ownedDNS01WitnessJSON(t, profile, map[string]any{"version": 1, "name": d.name, "alias": d.profile.Alias, "zone": d.profile.Zone,
		"address": d.profile.Address, "tsigName": d.profile.TSIGName, "tsigSecret": d.profile.TSIGSecret,
		"directory": f.url("directory"), "caAddress": strings.TrimPrefix(f.server.URL, "https://"),
		"transportRootPEM": certPEM(f.server.Certificate()), "issuerRootPEM": certPEM(f.root),
		"accountKeyPEM": keyPEM(key(t)), "leafKeyPEM": leafPEM})
	out, e := exec.CommandContext(ctx, bin, "acme-dns-issue", "--profile", profile, "--apply").CombinedOutput()
	var receipt struct{ State, Certificate, Fingerprint, AccountURL, ProfileSHA256 string }
	if e != nil || json.Unmarshal(out, &receipt) != nil || receipt.State != "issued_not_installed" ||
		receipt.Fingerprint == "" || receipt.AccountURL != f.url("account/1") || receipt.ProfileSHA256 == "" {
		t.Fatalf("native issuance receipt invalid: %v %s", e, out)
	}
	oldPEM, e := os.ReadFile(filepath.Join(root, receipt.Certificate))
	if e != nil {
		t.Fatal(e)
	}
	active := filepath.Join(root, "active.json")
	oldInput := ownedDNS01WitnessJSON(t, active, map[string]string{"certificatePEM": string(oldPEM), "privateKeyPEM": leafPEM})
	planPath := filepath.Join(root, "renew.json")
	plan := map[string]any{"version": 1, "profile": "profile.json", "profileSHA256": receipt.ProfileSHA256,
		"currentFingerprint": receipt.Fingerprint, "accountURL": receipt.AccountURL}
	if rolling {
		plan["version"] = 2
	}
	ownedDNS01WitnessJSON(t, planPath, plan)
	secondJournal := filepath.Join(root, "dns01-renewal-2.jsonl")
	if mode == "rolling-orphan" {
		if os.WriteFile(secondJournal, nil, 0600) != nil {
			t.Fatal("could not create orphan journal")
		}
	}
	f.mu.Lock()
	account := f.account
	f.failOrder = mode == "order_ack_lost"
	if mode == "wrong_leaf" {
		f.badCert = "san"
	}
	f.mu.Unlock()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(bind)
	origin := "https://" + net.JoinHostPort(d.name, port)
	var logName string
	start := func() func() {
		t.Helper()
		log, e := os.CreateTemp(root, "native-*.log")
		if e != nil {
			t.Fatal(e)
		}
		logName = log.Name()
		cmd := exec.CommandContext(ctx, bin, "--data="+data, "--listen="+bind, "--management-origin="+origin,
			"--management-tls-input="+active, "--management-acme-renew-dns01="+planPath)
		cmd.Stdout, cmd.Stderr = log, log
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case err := <-done:
				if err != nil && ctx.Err() == nil {
					t.Errorf("native renewal process did not stop cleanly: %v", err)
				}
			case <-time.After(4 * time.Second):
				_ = cmd.Process.Kill()
				t.Error("native renewal process did not stop")
			}
			_ = log.Close()
			if t.Failed() {
				raw, _ := os.ReadFile(log.Name())
				t.Log(string(raw))
			}
		}
		t.Cleanup(stop)
		return stop
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: d.name, RootCAs: f.issuerRoots},
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != net.JoinHostPort(d.name, port) {
				return nil, errors.New("unexpected HTTPS destination")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", bind)
		}}
	defer transport.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: transport, Timeout: time.Second, Jar: jar}
	var observedExpiry time.Time
	observe := func() string {
		r, e := client.Get(origin + "/health/ready")
		if e != nil {
			return ""
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			return ""
		}
		observedExpiry = r.TLS.PeerCertificates[0].NotAfter
		sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
		return hex.EncodeToString(sum[:])
	}
	wait := func(duration time.Duration, ready func() bool) {
		t.Helper()
		for until := time.Now().Add(duration); ctx.Err() == nil && time.Now().Before(until); time.Sleep(30 * time.Millisecond) {
			if ready() {
				return
			}
		}
		t.Fatal("expected native HTTPS outcome did not occur")
	}
	counts := func() (int, int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.account != account {
			t.Error("renewal re-registered the known account")
		}
		return f.orders, f.posts
	}
	login := func() {
		t.Helper()
		client.Jar, _ = cookiejar.New(nil)
		mode, e := client.Get(origin + "/api/auth/mode")
		if e != nil || mode.StatusCode != http.StatusOK {
			t.Fatalf("login intent unavailable: %v", e)
		}
		mode.Body.Close()
		req, _ := http.NewRequest(http.MethodPost, origin+"/api/login", strings.NewReader(`{"username":"fixture-owner","password":"disposable local certificate renewal witness"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("existing administrator could not log in: %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	stop := start()
	wait(3*time.Second, func() bool { return observe() == receipt.Fingerprint })
	login()
	if n, _ := counts(); n != 1 {
		t.Fatal("native process ordered before due")
	}
	journal := filepath.Join(root, "dns01-renewal.jsonl")
	if _, e = os.Lstat(journal); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("durable attempt was spent early")
	}
	if mode == "changed_policy" {
		plan["profileSHA256"] = strings.Repeat("0", 64)
		ownedDNS01WitnessJSON(t, planPath, plan)
		wait(4*time.Second, func() bool {
			b, _ := os.ReadFile(logName)
			return bytes.Contains(b, []byte("no automatic retry"))
		})
		if n, _ := counts(); n != 1 || observe() != receipt.Fingerprint {
			t.Fatal("revoked plan ordered or changed the active certificate")
		}
		return
	}
	if rolling {
		readStopped := func() bool {
			b, _ := os.ReadFile(logName)
			return bytes.Contains(b, []byte("no automatic retry"))
		}
		if mode == "rolling-orphan" {
			wait(4*time.Second, readStopped)
			if n, _ := counts(); n != 1 || observe() != receipt.Fingerprint {
				t.Fatal("orphan successor journal was treated as a fresh plan")
			}
			return
		}
		var first, second string
		wait(24*time.Second, func() bool {
			first = observe()
			return first != "" && first != receipt.Fingerprint
		})
		firstExpiry := observedExpiry
		if _, err := os.Lstat(secondJournal); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("second window spent its request early")
		}
		if n, _ := counts(); n != 2 {
			t.Fatal("second window ordered early")
		}
		if mode == "rolling-changed-ancestor" || mode == "rolling-replaced-ancestor" {
			raw, e := os.ReadFile(journal)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "rolling-changed-ancestor" {
				e = os.WriteFile(journal, append(raw, ' '), 0600)
			} else {
				// Byte-identical substitution under the same pathname must
				// still revoke the running process's pinned predecessor.
				replacement := filepath.Join(root, "synthetic-replacement.jsonl")
				e = os.WriteFile(replacement, raw, 0600)
				if e == nil {
					e = os.Rename(replacement, journal)
				}
			}
			if e != nil {
				t.Fatal("could not simulate changed ancestor journal")
			}
			wait(4*time.Second, readStopped)
			if n, _ := counts(); n != 2 || observe() != first {
				t.Fatal("changed ancestor was accepted or replaced the first successor")
			}
			return
		}
		if mode == "rolling-ack-lost" {
			// Restart while the first successor is enrolled but not due.
			stop()
			stop = start()
			wait(5*time.Second, func() bool { return observe() == first })
		}
		if mode == "rolling" {
			wait(22*time.Second, func() bool {
				second = observe()
				return second != "" && second != first && second != receipt.Fingerprint
			})
		} else {
			wait(22*time.Second, readStopped)
			if observe() != first {
				t.Fatal("failed second renewal did not retain the first verified successor")
			}
		}
		orderCount, postCount := counts()
		if orderCount != 3 {
			t.Fatal("expected exactly initial order and two due attempts", orderCount)
		}
		wantWrites := 3
		if mode != "rolling" {
			wantWrites = 2
		}
		add, del, vals := d.readback()
		if add != wantWrites || del != wantWrites || !slices.Equal(vals, []string{"seed-unrelated"}) {
			t.Fatal("rolling DNS mutations exceeded the grant", add, del, vals)
		}
		stop()
		want := first
		if mode == "rolling" {
			want = second
			// The first generation is a historical proof now; it must not
			// block correctly restoring the still-valid second successor.
			until := firstExpiry.Add(time.Second)
			wait(time.Until(until)+2*time.Second, func() bool { return !time.Now().Before(until) })
		}
		stop = start()
		wait(6*time.Second, func() bool { return observe() == want })
		login()
		if got, posts := counts(); got != orderCount || posts != postCount {
			t.Fatal("rolling restart created a third renewal or contacted the CA")
		}
		stop()
		t.Logf("native observation passed: %s", mode)
		return
	}

	newLeaf := ""
	if mode == "activated" {
		wait(22*time.Second, func() bool {
			newLeaf = observe()
			return newLeaf != "" && newLeaf != receipt.Fingerprint
		})
		login()
	} else {
		wait(22*time.Second, func() bool {
			b, _ := os.ReadFile(logName)
			return bytes.Contains(b, []byte("no automatic retry"))
		})
		gotInput, _ := os.ReadFile(active)
		if observe() != receipt.Fingerprint || !bytes.Equal(gotInput, oldInput) {
			t.Fatal("failure did not retain the exact originally served certificate and file")
		}
	}
	n, posts := counts()
	if n != 2 {
		t.Fatalf("wrong number of orders: %d", n)
	}
	wantWrites := 2
	if mode == "order_ack_lost" {
		wantWrites = 1
	}
	a, del, vals := d.readback()
	if a != wantWrites || del != wantWrites || !slices.Equal(vals, []string{"seed-unrelated"}) {
		t.Fatalf("DNS changed outside owned proof: %d %d %v", a, del, vals)
	}
	stop()
	stop = start()
	want := receipt.Fingerprint
	if mode == "activated" {
		want = newLeaf
	}
	wait(3*time.Second, func() bool { return observe() == want })
	time.Sleep(250 * time.Millisecond)
	if got, p := counts(); got != n || p != posts {
		t.Fatal("restart reconnected or ordered again")
	}
	login()
	stop()
	if mode == "activated" {
		// Recreate the disk state of a power loss after the fsynced issued
		// record but before the atomic rename. Recovery must stay read-only
		// with respect to DNS and CA and activate the exact known successor.
		if os.WriteFile(active, oldInput, 0600) != nil {
			t.Fatal("could not restore synthetic predecessor")
		}
		stop = start()
		wait(3*time.Second, func() bool { return observe() == newLeaf })
		if got, p := counts(); got != n || p != posts {
			t.Fatal("terminal restoration contacted CA")
		}
		stop()
	}
	t.Logf("native observation passed: %s", mode)
}
