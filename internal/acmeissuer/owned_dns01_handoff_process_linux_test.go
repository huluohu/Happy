//go:build linux

package acmeissuer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type renewalTransferFixture struct {
	profile, intent, receipt string
	probe                    func() string
	restart                  func(string)
	checkKey                 func()
	interrupted              <-chan struct{}
	complete                 func(string)
	register                 func(string, string)
	replace                  func(string, string, string, *http.Client)
}

func setupRenewalTransferFixture(t *testing.T, ctx context.Context, bin, mode string, f *protocolFixture, previous string, pair []byte) *renewalTransferFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	mkdir := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	senderDir, receiverDir, activeDir := mkdir("public-sender"), mkdir("public-receiver"), mkdir("public-active")
	senderGuard, receiverGuard := mkdir("sender-guard"), mkdir("receiver-guard")
	path := filepath.Join(activeDir, "pair.json")
	if err := os.WriteFile(path, pair, 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	makeTransport := func(dir string, serial int64, usage x509.ExtKeyUsage) (string, string) {
		t.Helper()
		k := key(t)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"transfer.owned.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, f.root, k.Public(), f.rootKey)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "transfer.json")
		ownedDNS01WitnessJSON(t, path, map[string]string{"certificatePEM": pairedWebsiteCertPEM(der), "privateKeyPEM": pairedWebsiteKeyPEM(t, k)})
		hash := sha256.Sum256(der)
		return path, hex.EncodeToString(hash[:])
	}
	serverFile, serverPin := makeTransport(receiverDir, 201, x509.ExtKeyUsageServerAuth)
	clientFile, clientPin := makeTransport(senderDir, 202, x509.ExtKeyUsageClientAuth)
	if mode == "handoff-wrong-peer" {
		_, serverPin = makeTransport(mkdir("other-transfer"), 203, x509.ExtKeyUsageServerAuth)
	}
	ca := filepath.Join(dir, "transfer-ca.pem")
	if err := os.WriteFile(ca, []byte(pairedWebsiteCertPEM(f.root.Raw)), 0600); err != nil {
		t.Fatal(err)
	}
	recvBind, recvPort := pairedWebsiteListen(t)
	publicBind, publicPort := pairedWebsiteListen(t)
	service := "https://owned.test:" + publicPort
	endpoint := "https://transfer.owned.test:" + recvPort
	expires := now.Add(5 * time.Minute)
	if mode == "handoff-expired" {
		expires = now.Add(-time.Second)
	}
	grant := sha256.Sum256([]byte("owned renewal grant fixture"))
	caps := hex.EncodeToString(grant[:])
	version := 2
	if strings.HasPrefix(mode, "handoff-series-") {
		version = 3
	}
	enroll := func(dir, bind, transport, peer, active, guard string) string {
		path := filepath.Join(dir, "profile.json")
		ownedDNS01WitnessJSON(t, path, map[string]any{
			"version": version, "endpoint": endpoint, "bind": bind, "transportInput": transport, "peerCA": ca, "peerFingerprint": peer,
			"siteOrigin": service, "siteInput": active, "guardDirectory": guard, "previousLeaf": previous,
			"grant": caps, "expires": expires.UTC().Truncate(time.Second).Format(time.RFC3339), "label": "接收端 A",
		})
		return path
	}
	receiverProfile := enroll(receiverDir, recvBind, serverFile, clientPin, path, receiverGuard)
	senderBind := recvBind
	var interrupted <-chan struct{}
	attempted := func() bool {
		_, err := os.Stat(filepath.Join(senderGuard, "certificate-handoff.json"))
		return err == nil
	}
	if mode == "handoff-interrupted" || mode == "handoff-series-missed" {
		senderBind, interrupted = holdHandoffDispatch(t, recvBind, attempted)
	} else if mode == "handoff-reply-lost" {
		senderBind, interrupted = discardHandoffReply(t, recvBind, attempted, func() bool {
			_, err := os.Stat(filepath.Join(receiverGuard, "certificate-handoff.json"))
			raw, rerr := os.ReadFile(path)
			return err == nil && rerr == nil && !bytes.Equal(raw, pair)
		})
	}
	senderProfile := enroll(senderDir, senderBind, clientFile, serverPin, "", senderGuard)
	startSite := func() pairedWebsiteFixtureProc {
		return startPairedWebsiteFixture(t, ctx, bin, dir, "--data="+activeDir, "--listen="+publicBind,
			"--management-origin="+service, "--management-tls-input="+path, "--management-tls-reload")
	}
	startReceiver := func() pairedWebsiteFixtureProc {
		return startPairedWebsiteFixture(t, ctx, bin, dir, "tls-handoff", "receive", "--profile="+receiverProfile)
	}
	listener, receiver := startSite(), startReceiver()
	client := pairedWebsiteFixtureClient(t, publicBind, f.issuerRoots, "owned.test:"+publicPort)
	probe := func() string { return pairedWebsiteObserve(client, service+"/health/ready", "") }
	wait := func(want string) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(40 * time.Millisecond) {
			c, err := net.DialTimeout("tcp4", recvBind, 60*time.Millisecond)
			if err == nil {
				_ = c.Close()
				if probe() == want {
					return
				}
			}
		}
		t.Fatal("receiver did not serve the exact preceding certificate")
	}
	wait(previous)
	return &renewalTransferFixture{
		profile: senderProfile, intent: filepath.Join(senderGuard, "certificate-handoff.json"), receipt: filepath.Join(receiverGuard, "certificate-handoff.json"),
		probe: probe, interrupted: interrupted, restart: func(want string) {
			receiver.stop()
			listener.stop()
			listener, receiver = startSite(), startReceiver()
			wait(want)
		},
		checkKey: func() {
			var prev, next map[string]string
			raw, err := os.ReadFile(path)
			if err != nil || json.Unmarshal(pair, &prev) != nil || json.Unmarshal(raw, &next) != nil ||
				!bytes.Equal([]byte(prev["privateKeyPEM"]), []byte(next["privateKeyPEM"])) || next["privateKeyPEM"] == "" {
				t.Fatal("receiver did not retain its local private key")
			}
		},
	}
}

// No bytes on the one dispatch connection reach the receiver. Read-only
// readiness polls do not enter this branch, even with different host clocks.
func holdHandoffDispatch(t *testing.T, target string, attempted func() bool) (string, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blocked, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release); _ = l.Close() })
	var intercepted atomic.Bool
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if attempted() && intercepted.CompareAndSwap(false, true) {
				close(blocked)
				go func() { <-release; _ = c.Close() }()
				continue
			}
			go func() {
				defer c.Close()
				up, err := net.DialTimeout("tcp4", target, time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return l.Addr().String(), blocked
}

// After the peer's TLS handshake, withhold only the attempt's response
// until the actual receiving process stages the new certificate. The relay
// never decrypts the traffic and fresh receipt probes still pass normally.
func discardHandoffReply(t *testing.T, target string, attempted, staged func() bool) (string, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cut := make(chan struct{})
	var intercepted atomic.Bool
	go func() {
		for {
			down, err := l.Accept()
			if err != nil {
				return
			}
			dispatch := attempted() && intercepted.CompareAndSwap(false, true)
			go func() {
				defer down.Close()
				up, err := net.DialTimeout("tcp4", target, time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				if !dispatch {
					go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
					_, _ = io.Copy(down, up)
					return
				}
				var afterHello atomic.Bool
				go func() {
					defer up.Close()
					for i := 0; ; i++ {
						var hdr [5]byte
						if _, err := io.ReadFull(down, hdr[:]); err != nil {
							return
						}
						data := make([]byte, int(binary.BigEndian.Uint16(hdr[3:])))
						if _, err := io.ReadFull(down, data); err != nil {
							return
						}
						if i > 0 {
							afterHello.Store(true)
						}
						if _, err := up.Write(append(hdr[:], data...)); err != nil {
							return
						}
					}
				}()
				buf := make([]byte, 32<<10)
				for {
					n, err := up.Read(buf)
					if n > 0 && afterHello.Load() {
						for limit := time.Now().Add(5 * time.Second); time.Now().Before(limit); time.Sleep(20 * time.Millisecond) {
							if staged() {
								close(cut)
								return
							}
						}
						return
					}
					if n > 0 {
						if _, send := down.Write(buf[:n]); send != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String(), cut
}

func checkHandoffInChromium(t *testing.T, ctx context.Context, chrome, manager, dir, phase string) {
	t.Helper()
	script, err := filepath.Abs("../../web/tests/paired-renewal-browser.mjs")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "node", script, chrome, manager, dir, "", phase)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Chromium %s: %v %s", phase, err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}
