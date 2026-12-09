//go:build linux

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func handoffTestTransport(t *testing.T, ca reloadTestCA, serial int64, use x509.ExtKeyUsage) ([]byte, string) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	doc, _ := json.Marshal(map[string]string{"certificatePEM": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))})
	h := sha256.Sum256(der)
	return doc, hex.EncodeToString(h[:])
}

type handoffProc struct {
	stop   func()
	output func() string
}

func startHandoffProc(t *testing.T, ctx context.Context, bin string, args ...string) handoffProc {
	t.Helper()
	f, e := os.CreateTemp(t.TempDir(), "handoff-native-")
	if e != nil {
		t.Fatal(e)
	}
	path := f.Name()
	c := exec.CommandContext(ctx, bin, args...)
	c.Stdout, c.Stderr = f, f
	if e = c.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = c.Process.Signal(os.Interrupt)
			select {
			case e := <-done:
				if e != nil && ctx.Err() == nil {
					t.Errorf("native process: %v", e)
				}
			case <-time.After(8 * time.Second):
				_ = c.Process.Kill()
				<-done
				t.Error("native process did not exit")
			}
			_ = f.Close()
			if t.Failed() {
				v, _ := os.ReadFile(path)
				t.Log(string(v))
			}
		})
	}
	t.Cleanup(stop)
	return handoffProc{stop: stop, output: func() string { raw, _ := os.ReadFile(path); return string(raw) }}
}

func handoffReserve(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	_ = l.Close()
	return a
}

func handoffOrigin(t *testing.T, bind string) string {
	t.Helper()
	_, port, e := net.SplitHostPort(bind)
	if e != nil {
		t.Fatal(e)
	}
	return "https://localhost:" + port
}

// The relay passes the entire first TLS connection (the read-only ready
// probe). On the separate POST connection it passes the server TLS handshake,
// then withholds application replies until the receiver has atomically replaced
// its input. No production fault flag and no decrypted key in the relay.
func handoffDropAcknowledgement(t *testing.T, target string, staged func() bool) (string, *atomic.Int32) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = l.Close() })
	var count atomic.Int32
	go func() {
		for {
			down, e := l.Accept()
			if e != nil {
				return
			}
			n := count.Add(1)
			go func() {
				defer down.Close()
				up, e := net.DialTimeout("tcp4", target, time.Second)
				if e != nil {
					return
				}
				defer up.Close()
				if n != 2 {
					go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
					_, _ = io.Copy(down, up)
					return
				}
				var afterHello atomic.Bool
				go func() {
					defer up.Close()
					for i := 0; ; i++ {
						var hdr [5]byte
						if _, e := io.ReadFull(down, hdr[:]); e != nil {
							return
						}
						v := make([]byte, int(binary.BigEndian.Uint16(hdr[3:])))
						if _, e := io.ReadFull(down, v); e != nil {
							return
						}
						if i > 0 {
							afterHello.Store(true)
						}
						if _, e := up.Write(append(hdr[:], v...)); e != nil {
							return
						}
					}
				}()
				buf := make([]byte, 32<<10)
				for {
					j, e := up.Read(buf)
					if afterHello.Load() {
						for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
							if staged() {
								return
							}
						}
						return
					}
					if j > 0 {
						if _, w := down.Write(buf[:j]); w != nil {
							return
						}
					}
					if e != nil {
						return
					}
				}
			}()
		}
	}()
	return l.Addr().String(), &count
}

// Barrier on the second dial (after the sender persisted its intent). No
// bytes from that dial reach the receiver, and no process-local hook is used.
func handoffHoldBeforeActivation(t *testing.T, target string) (string, *atomic.Int32, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blocked, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(release); _ = l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if n.Add(1) == 2 {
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
	return l.Addr().String(), &n, blocked
}

func TestExactHappyTLSHandoff(t *testing.T) {
	bin := os.Getenv("HAPPY_TLS_HANDOFF_WITNESS_BINARY")
	if bin == "" {
		t.Skip("exact built Happy required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	for _, mode := range []string{"live", "lost-ack", "pre-activation-crash"} {
		t.Run(mode, func(t *testing.T) {
			ca, trans := reloadCA(t, 41), reloadCA(t, 51)
			now := time.Now()
			pairA, hashA := ca.material(t, 42, now.Add(time.Hour))
			pairB, hashB := ca.material(t, 43, now.Add(2*time.Hour))
			a, b := hex.EncodeToString(hashA[:]), hex.EncodeToString(hashB[:])
			peer, pin := handoffTestTransport(t, trans, 52, x509.ExtKeyUsageServerAuth)
			client, clientPin := handoffTestTransport(t, trans, 53, x509.ExtKeyUsageClientAuth)
			wrong, wPin := handoffTestTransport(t, trans, 54, x509.ExtKeyUsageServerAuth)
			_ = wPin
			root := t.TempDir()
			mkdir := func(name string) string {
				path := filepath.Join(root, name)
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
				return path
			}
			siteDir, receiveDir, sendDir := mkdir("site"), mkdir("receiver"), mkdir("sender")
			recGuard, sendGuard := mkdir("receive-guard"), mkdir("send-guard")
			write := func(d, n string, v []byte) string {
				path := filepath.Join(d, n)
				if e := os.WriteFile(path, v, 0600); e != nil {
					t.Fatal(e)
				}
				return path
			}
			cfg := func(dir, name string, v map[string]any) string {
				payload, _ := json.Marshal(v)
				return write(dir, name, payload)
			}
			siteInput, candidate := write(siteDir, "active.json", pairA), write(sendDir, "candidate.json", pairB)
			operatorCA := write(sendDir, "public-site-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}))
			capem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trans.der})
			siteBind, receiverBind := handoffReserve(t), handoffReserve(t)
			siteOrigin, endpoint := handoffOrigin(t, siteBind), handoffOrigin(t, receiverBind)
			serverProfile := map[string]any{"version": 1, "endpoint": endpoint, "bind": receiverBind, "transportInput": write(receiveDir, "transport.json", peer),
				"peerCA": write(receiveDir, "trust.pem", capem), "peerFingerprint": clientPin, "siteOrigin": siteOrigin, "siteInput": siteInput,
				"guardDirectory": recGuard, "previousLeaf": a, "nextLeaf": b}
			serverCfg := cfg(receiveDir, "profile.json", serverProfile)
			dial := receiverBind
			var connections *atomic.Int32
			var blocked <-chan struct{}
			if mode == "lost-ack" {
				dial, connections = handoffDropAcknowledgement(t, receiverBind, func() bool { v, e := os.ReadFile(siteInput); return e == nil && string(v) == string(pairB) })
			} else if mode == "pre-activation-crash" {
				dial, connections, blocked = handoffHoldBeforeActivation(t, receiverBind)
			}
			clientProfile := map[string]any{"version": 1, "endpoint": endpoint, "bind": dial, "transportInput": write(sendDir, "transport.json", client),
				"peerCA": write(sendDir, "trust.pem", capem), "peerFingerprint": pin, "siteOrigin": siteOrigin,
				"guardDirectory": sendGuard, "previousLeaf": a, "nextLeaf": b}
			senderCfg := cfg(sendDir, "profile.json", clientProfile)
			run := func(args ...string) (string, error) {
				out, e := exec.CommandContext(ctx, bin, args...).CombinedOutput()
				return strings.TrimSpace(string(out)), e
			}
			publicConfirm := func(expected string) (string, error) {
				return run("tls-confirm", "--origin="+siteOrigin, "--trust-ca="+operatorCA, "--expect-leaf-sha256="+expected)
			}
			site := func() handoffProc {
				return startHandoffProc(t, ctx, bin, "--data="+siteDir, "--listen="+siteBind, "--management-origin="+siteOrigin,
					"--management-tls-input="+siteInput, "--management-tls-reload")
			}
			active := site()
			until := func(f func() bool) {
				t.Helper()
				for stop := time.Now().Add(17 * time.Second); time.Now().Before(stop) && ctx.Err() == nil; time.Sleep(65 * time.Millisecond) {
					if f() {
						return
					}
				}
				t.Fatal("expected exact handoff state not observed")
			}
			until(func() bool {
				out, e := run("tls-confirm", "--origin="+siteOrigin, "--input="+siteInput, "--expect-leaf-sha256="+a)
				return e == nil && strings.Contains(out, a)
			})
			if mode == "live" {
				var wrongIdentity struct {
					Certificate string `json:"certificatePEM"`
					PrivateKey  string `json:"privateKeyPEM"`
				}
				_ = json.Unmarshal(wrong, &wrongIdentity)
				cert, e := tls.X509KeyPair([]byte(wrongIdentity.Certificate), []byte(wrongIdentity.PrivateKey))
				if e != nil {
					t.Fatal(e)
				}
				wbind := handoffReserve(t)
				wrongCfg := map[string]any{}
				for k, v := range clientProfile {
					wrongCfg[k] = v
				}
				wrongCfg["bind"], wrongCfg["endpoint"] = wbind, handoffOrigin(t, wbind)
				var bytes atomic.Int64
				roots := x509.NewCertPool()
				roots.AddCert(trans.cert)
				l, e := net.Listen("tcp4", wbind)
				if e != nil {
					t.Fatal(e)
				}
				rogue := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert},
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						body, _ := io.ReadAll(r.Body)
						bytes.Add(int64(len(body)) + 1)
					})}
				go rogue.ServeTLS(l, "", "")
				wrongP := cfg(sendDir, "wrong.json", wrongCfg)
				if _, e = run("tls-handoff", "send", "--profile="+wrongP, "--candidate="+candidate, "--confirm"); e == nil || bytes.Load() != 0 {
					t.Fatal("wrong trusted transport received HTTP data", e, bytes.Load())
				}
				_ = rogue.Close()
				if _, e = os.Stat(filepath.Join(sendGuard, "certificate-handoff.json")); !os.IsNotExist(e) {
					t.Fatal("wrong receiver consumed delivery intent", e)
				}
			}
			receive := func() handoffProc {
				return startHandoffProc(t, ctx, bin, "tls-handoff", "receive", "--profile="+serverCfg)
			}
			target := receive()
			// For the loss fixture, poll only readiness of the raw real listener;
			// first proxied TLS request still belongs to the client's GET.
			until(func() bool {
				x, e := net.DialTimeout("tcp4", receiverBind, 50*time.Millisecond)
				if e == nil {
					_ = x.Close()
				}
				return e == nil
			})
			if mode == "pre-activation-crash" {
				send := exec.CommandContext(ctx, bin, "tls-handoff", "send", "--profile="+senderCfg, "--candidate="+candidate, "--confirm")
				if err := send.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = send.Process.Kill() })
				select {
				case <-blocked:
				case <-time.After(4 * time.Second):
					_ = send.Process.Kill()
					_ = send.Wait()
					t.Fatal("sender did not reach the post-intent dial")
				}
				if err := send.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				if send.Wait() == nil {
					t.Fatal("sender process did not die at the barrier")
				}
				if _, err := os.Stat(filepath.Join(sendGuard, "certificate-handoff.json")); err != nil {
					t.Fatal("sender intent was not durable", err)
				}
				if _, err := os.Stat(filepath.Join(recGuard, "certificate-handoff.json")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("receiver recorded interrupted request", err)
				}
				target.stop()
				active.stop()
				active, target = site(), receive()
				until(func() bool {
					out, err := run("tls-confirm", "--origin="+siteOrigin, "--input="+siteInput, "--expect-leaf-sha256="+a)
					return err == nil && strings.Contains(out, a)
				})
				until(func() bool {
					c, err := net.DialTimeout("tcp4", receiverBind, 50*time.Millisecond)
					if err == nil {
						_ = c.Close()
					}
					return err == nil
				})
				// A fresh sender guard sees the receiver as ready. The spent
				// guard must instead report unresolved and block even a dial
				// on subsequent attempted sends.
				clientProfile["guardDirectory"] = mkdir("unused-guard")
				readOnly := cfg(sendDir, "read-only.json", clientProfile)
				if out, err := run("tls-handoff", "status", "--profile="+readOnly); err != nil || out != "ready "+b {
					t.Fatal("receiver lost its read-only readiness", out, err)
				}
				if out, err := run("tls-handoff", "status", "--profile="+senderCfg); err != nil || out != "unconfirmed "+b {
					t.Fatal("spent attempt must never report ready", out, err)
				}
				before := connections.Load()
				if out, err := run("tls-handoff", "send", "--profile="+senderCfg, "--candidate="+candidate, "--confirm"); err == nil || !strings.Contains(out, "tls_handoff_replay_or_stale") || connections.Load() != before {
					t.Fatal("spent attempt reached transport", out, err, before, connections.Load())
				}
				if out, err := publicConfirm(a); err != nil || out != "live-leaf-confirmed "+a {
					t.Fatal("public operator check lost the still-active original leaf", out, err)
				}
				if out, err := publicConfirm(b); err == nil || !strings.Contains(out, "tls_confirm_leaf_mismatch") {
					t.Fatal("operator confirmed an unactivated candidate as live", out, err)
				}
				if disk, err := os.ReadFile(siteInput); err != nil || string(disk) != string(pairA) {
					t.Fatal("old pair not preserved", err)
				}
				target.stop()
				if out, err := run("tls-handoff", "status", "--profile="+senderCfg); err != nil || out != "unconfirmed "+b {
					t.Fatal("lost receiver must not erase known unresolved state", out, err)
				}
				t.Log("sender killed after durable intent; restarted receiver still serves old leaf, sender remains unresolved and retry never dials; an operator using public CA verified only the original leaf")
				return
			}
			out, e := run("tls-handoff", "send", "--profile="+senderCfg, "--candidate="+candidate, "--confirm")
			if mode == "lost-ack" {
				if e == nil || !strings.Contains(out, "tls_handoff_unconfirmed_check_status") || connections.Load() != 2 {
					t.Fatal("sender did not get expected lost acknowledgement", out, e, connections.Load())
				}
			} else if e != nil || out != "staged "+b {
				t.Fatal("sender did not receive exact staged receipt", out, e)
			}
			disk, e := os.ReadFile(siteInput)
			if e != nil || string(disk) != string(pairB) {
				t.Fatal("receiver did not stage matching pair", e)
			}
			target.stop()
			active.stop()
			active = site()
			target = receive()
			until(func() bool {
				out, e := run("tls-confirm", "--origin="+siteOrigin, "--input="+siteInput, "--expect-leaf-sha256="+b)
				return e == nil && strings.Contains(out, b)
			})
			until(func() bool {
				c, e := net.DialTimeout("tcp4", receiverBind, 50*time.Millisecond)
				if e == nil {
					_ = c.Close()
				}
				return e == nil
			})
			if out, e := run("tls-handoff", "status", "--profile="+senderCfg); e != nil || out != "live-confirmed "+b {
				t.Fatal("fresh receipt after receiver restart", out, e)
			}
			// The operator can reconcile from a separate public root and the
			// intended digest without using the receiver's key input, even
			// after the dispatcher lost its acknowledgement and both processes restarted.
			receiverReceipt := filepath.Join(recGuard, "certificate-handoff.json")
			record, err := os.ReadFile(receiverReceipt)
			if err != nil {
				t.Fatal("receiver did not retain its durable receipt", err)
			}
			if out, err := publicConfirm(b); err != nil || out != "live-leaf-confirmed "+b {
				t.Fatal("operator cannot independently confirm installed leaf", out, err)
			}
			if out, err := publicConfirm(a); err == nil || !strings.Contains(out, "tls_confirm_leaf_mismatch") {
				t.Fatal("operator public-only confirmation did not reject predecessor", out, err)
			}
			recordAfter, err := os.ReadFile(receiverReceipt)
			diskAfter, diskErr := os.ReadFile(siteInput)
			if err != nil || diskErr != nil || string(recordAfter) != string(record) || string(diskAfter) != string(pairB) {
				t.Fatal("public-only operator check changed receiver receipt or active input", err, diskErr)
			}
			if mode == "lost-ack" && connections.Load() != 3 {
				t.Fatal("receiver status re-sent or retried", connections.Load())
			}
			if _, e = run("tls-handoff", "send", "--profile="+senderCfg, "--candidate="+candidate, "--confirm"); e == nil {
				t.Fatal("reused approval sent the pair")
			}
			if mode == "live" {
				// A genuinely older valid certificate with the same issuer and
				// the correct peer must not replace the new active pair or floor.
				oldFloor, e := os.ReadFile(filepath.Join(recGuard, "certificate-handoff.json"))
				if e != nil {
					t.Fatal(e)
				}
				target.stop()
				serverProfile["previousLeaf"], serverProfile["nextLeaf"] = b, a
				cfg(receiveDir, "profile.json", serverProfile)
				target = receive()
				clientProfile["previousLeaf"], clientProfile["nextLeaf"] = b, a
				clientProfile["guardDirectory"] = mkdir("rollback-guard")
				rollback := cfg(sendDir, "rollback.json", clientProfile)
				until(func() bool {
					out, e := run("tls-handoff", "status", "--profile="+rollback)
					return e == nil && out == "ready "+a
				})
				older := write(sendDir, "older.json", pairA)
				if out, e := run("tls-handoff", "send", "--profile="+rollback, "--candidate="+older, "--confirm"); e == nil || !strings.Contains(out, "tls_handoff_rejected") {
					t.Fatal("older pair did not receive explicit rejection", out, e)
				}
				floor, _ := os.ReadFile(filepath.Join(recGuard, "certificate-handoff.json"))
				onDisk, _ := os.ReadFile(siteInput)
				if string(floor) != string(oldFloor) || string(onDisk) != string(pairB) {
					t.Fatal("older pair mutated active input or durable floor")
				}
				if out, e := run("tls-confirm", "--origin="+siteOrigin, "--input="+siteInput, "--expect-leaf-sha256="+b); e != nil || !strings.Contains(out, b) {
					t.Fatal("older pair changed live leaf", out, e)
				}
				target.stop()
				pairC, hashC := ca.material(t, 44, now.Add(3*time.Hour))
				c := hex.EncodeToString(hashC[:])
				serverProfile["nextLeaf"] = c
				cfg(receiveDir, "profile.json", serverProfile)
				target = receive()
				clientProfile["nextLeaf"] = c
				clientProfile["guardDirectory"] = sendGuard
				recheck := cfg(sendDir, "renewal.json", clientProfile)
				until(func() bool {
					out, e := run("tls-handoff", "status", "--profile="+recheck)
					return e == nil && out == "ready "+c
				})
				if out, e := run("tls-handoff", "send", "--profile="+recheck, "--candidate="+write(sendDir, "newer.json", pairC), "--confirm"); e != nil || out != "staged "+c {
					t.Fatal("strictly newer pair was refused after an invalid rollback", out, e)
				}
				active.stop()
				active = site()
				until(func() bool {
					out, e := run("tls-handoff", "status", "--profile="+recheck)
					return e == nil && out == "live-confirmed "+c
				})
			}
			// A trusted transport can try another predecessor, but the durable
			// receiver floor forbids even a local enrollment of the stale pair.
			target.stop()
			serverProfile["previousLeaf"], serverProfile["nextLeaf"] = a, b
			cfg(receiveDir, "profile.json", serverProfile)
			// Simulate the old input being presented again before re-enrollment.
			// Receipt must deny readiness rather than resetting after restart.
			write(siteDir, "active.json", pairA)
			target = receive()
			until(func() bool {
				out, e := run("tls-handoff", "status", "--profile="+senderCfg)
				return e == nil && out == "unconfirmed "+b
			})
			if _, e = run("tls-handoff", "send", "--profile="+senderCfg, "--candidate="+candidate, "--confirm"); e == nil {
				t.Fatal("old predecessor bypassed durable guard")
			}
			target.stop()
			active.stop()
			t.Log("actual Happy CLI staged a verified pair; restart and public-CA-only fresh TLS confirmed it without changing the receipt or input; stale predecessor refused")
		})
	}
}
