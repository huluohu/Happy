//go:build linux

package core

import (
	"bytes"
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
	var active *ManagementTLS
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
		if active == nil {
			active, err = LoadReloadableManagementTLS(source, "https://"+host+":18443")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(active.Close)
		} else if changed, err := active.Reload(); err != nil || !changed {
			t.Fatalf("failed to reload exact synthetic TLS input: changed=%v, err=%v", changed, err)
		}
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
	verifyTLS := func(cfg *tls.Config, want string) {
		t.Helper()
		serverWire, clientWire := net.Pipe()
		defer serverWire.Close()
		defer clientWire.Close()
		deadline := time.Now().Add(3 * time.Second)
		_ = serverWire.SetDeadline(deadline)
		_ = clientWire.SetDeadline(deadline)
		server := tls.Server(serverWire, cfg)
		client := tls.Client(clientWire, &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12})
		done := make(chan error, 1)
		go func() { done <- server.Handshake() }()
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := certificateHash(client.ConnectionState().PeerCertificates[0].Raw); got != want {
			t.Fatalf("TLS served wrong leaf: %s, want %s", got, want)
		}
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
		verifyTLS(&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, want)
	}

	oldLeaf := setInput(302, time.Hour)
	allow := func() bool { return true }
	root, err := os.OpenRoot(private)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info := func(path string) os.FileInfo {
		t.Helper()
		item, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	pin := func(name string) ownedDNS01RenewalPin {
		t.Helper()
		if err := os.WriteFile(filepath.Join(private, name), []byte("owned mapping witness"), 0600); err != nil {
			t.Fatal(err)
		}
		raw, pin, err := readOwnedDNS01Pinned(root, name, 64)
		clear(raw)
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	control := &frontendRenewalControl{binding: "owned fixture", profileCurrent: allow}
	n := &nativeSharedTLS{
		ctx: t.Context(), pairApex: host, control: control, pairMappingInfo: info(target),
		paired: &OwnedDNS01Renewal{root: root, dir: private, dirInfo: info(private), plan: pin("plan"), profile: pin("profile")},
		sites:  map[string]*nativeSharedSite{host: {tls: active, config: nativeSharedACMESite{Host: host, TLSInput: source, Mapping: target}}},
	}
	gateway := &Gateway{nativeSharedTLS: n}
	gateway.state.FrontendPairRenewal = &frontendPairRenewalDisk{Binding: control.binding, Revision: 1, Enabled: true}
	assertReadback := func(leaf, phase string) {
		t.Helper()
		verifyTLS(active.TLSConfig(), leaf)
		if got := gateway.pairRenewalStatusLocked(); got == nil || got.ActiveLeafSHA256 != leaf || got.MappingPhase != phase {
			t.Fatalf("HTTPS leaf %s: want mapping %s, got %+v", leaf, phase, got)
		}
	}
	n.publishPairMapping(t.Context(), oldLeaf)
	oldIndex := readIndex()
	verifyHeldConsumer(oldIndex, oldLeaf)
	assertReadback(oldLeaf, "current")

	nextLeaf := setInput(303, 2*time.Hour)
	// New handshakes have switched; current.json still names the old pair.
	// This is the interval between activation and the mapping callback return.
	verifyHeldConsumer(readIndex(), oldLeaf)
	assertReadback(nextLeaf, "pending")
	checks := 0
	err = publishNativeACMEPair(t.Context(), target, source, host, oldLeaf, active, func() bool {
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

	if err := os.Chmod(target, 0755); err != nil {
		t.Fatal(err)
	}
	n.publishPairMapping(t.Context(), oldLeaf)
	assertReadback(nextLeaf, "refused")
	verifyHeldConsumer(readIndex(), oldLeaf)
	if err := os.Chmod(target, 0700); err != nil {
		t.Fatal(err)
	}
	n.publishPairMapping(t.Context(), oldLeaf)
	assertReadback(nextLeaf, "current")
	after, err := os.Stat(generation)
	if err != nil || !os.SameFile(before, after) || mappedFixtureGenerations(target) != 2 {
		t.Fatalf("retry did not reuse the staged generation: %v", err)
	}
	verifyHeldConsumer(readIndex(), nextLeaf)
	verifyHeldConsumer(oldIndex, oldLeaf)

	thirdLeaf := setInput(304, 3*time.Hour)
	verifyHeldConsumer(readIndex(), nextLeaf)
	assertReadback(thirdLeaf, "pending")
}
