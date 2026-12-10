//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTLSMapResolvePinsOneGenerationForAnIndependentListener(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mapping")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(dir, 0700))
	ca := reloadCA(t, 1)
	put := func(serial int64) (digest, cert, key string) {
		raw, digestBytes := ca.material(t, serial, time.Now().Add(2*time.Hour))
		digest = hex.EncodeToString(digestBytes[:])
		var body map[string]string
		must(json.Unmarshal(raw, &body))
		pair := filepath.Join(dir, "pair-"+digest)
		must(os.Mkdir(pair, 0700))
		cert, key = filepath.Join(pair, "fullchain.pem"), filepath.Join(pair, "privkey.pem")
		must(os.WriteFile(cert, []byte(body["certificatePEM"]), 0600))
		must(os.WriteFile(key, []byte(body["privateKeyPEM"]), 0600))
		return
	}
	first, _, firstKey := put(2)
	next, nextCert, nextKey := put(3)
	current := filepath.Join(dir, "current.json")
	publish := func(host, leaf, pair string) {
		value, err := json.Marshal(map[string]any{"version": 1, "host": host, "leafSHA256": leaf, "pair": pair})
		must(err)
		must(os.WriteFile(current+".stage", value, 0600))
		must(os.Rename(current+".stage", current))
	}
	type receipt struct{ Host, LeafSHA256, Fullchain, PrivateKey string }
	resolve := func(wantErr bool) receipt {
		t.Helper()
		var out bytes.Buffer
		err := runTLSMap([]string{"resolve", "--directory=" + dir, "--host=localhost"}, &out)
		if wantErr {
			if err == nil || out.Len() != 0 {
				t.Fatalf("unsafe mapping produced receipt: err=%v output=%q", err, out.String())
			}
			return receipt{}
		}
		must(err)
		if strings.Contains(out.String(), "BEGIN") {
			t.Fatal("resolver exposed material")
		}
		var r receipt
		must(json.Unmarshal(out.Bytes(), &r))
		return r
	}
	resolve(true)
	publish("wrong.test", first, "pair-"+first)
	resolve(true)
	publish("localhost", first, "../pair-"+first)
	resolve(true)
	publish("localhost", first, "pair-"+first)
	for _, args := range [][]string{
		{"resolve", "--directory=" + dir, "--host=wrong.test", "--host=localhost"},
		{"resolve", "--directory=/not-this-mapping", "--directory=" + dir, "--host=localhost"},
	} {
		var out bytes.Buffer
		if err := runTLSMap(args, &out); err != errTLSMapUsage || out.Len() != 0 {
			t.Fatalf("duplicate selector must fail without a receipt: %v %q", err, out.String())
		}
	}
	r := resolve(false)
	if r.LeafSHA256 != first || r.Host != "localhost" || r.PrivateKey != firstKey {
		t.Fatalf("incorrect initial receipt: %+v", r)
	}
	publish("localhost", next, "pair-"+next)
	if err := os.Rename(nextKey, nextKey+".saved"); err != nil {
		t.Fatal(err)
	}
	resolve(true)
	must(os.Symlink(nextKey+".saved", nextKey))
	resolve(true)
	must(os.Remove(nextKey))
	foreignKey, err := os.ReadFile(firstKey)
	must(err)
	defer clear(foreignKey)
	must(os.WriteFile(nextKey, foreignKey, 0600))
	resolve(true)
	must(os.Rename(nextKey+".saved", nextKey))
	r2 := resolve(false)
	if r2.LeafSHA256 != next || r2.Fullchain != nextCert || r2.PrivateKey != nextKey {
		t.Fatalf("incorrect next receipt: %+v", r2)
	}
	check := func(receipt receipt) {
		t.Helper()
		pair, err := tls.LoadX509KeyPair(receipt.Fullchain, receipt.PrivateKey)
		must(err)
		listener, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		must(err)
		defer listener.Close()
		done := make(chan error, 1)
		go func() {
			c, e := listener.Accept()
			if e != nil {
				done <- e
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			done <- c.(*tls.Conn).Handshake()
		}()
		roots := x509.NewCertPool()
		roots.AddCert(ca.cert)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		client, err := (&tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS12}}).DialContext(ctx, "tcp4", listener.Addr().String())
		must(err)
		defer client.Close()
		state := client.(*tls.Conn).ConnectionState()
		if len(state.VerifiedChains) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, pair.Certificate[0]) {
			t.Fatal("wrong TLS generation")
		}
		must(<-done)
	}
	check(r)
	check(r2)
}
