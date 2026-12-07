//go:build linux

package acmeissuer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type receiverInvitation struct {
	Version    int    `json:"version"`
	Endpoint   string `json:"endpoint"`
	Bind       string `json:"bind"`
	SiteOrigin string `json:"siteOrigin"`
	Previous   string `json:"previousLeaf"`
	Peer       string `json:"peerFingerprint"`
	CA         string `json:"receiverCAPEM"`
	Grant      string `json:"grant"`
	Expires    string `json:"expires"`
	Label      string `json:"label"`
}

func setupManagedRenewalTransferFixture(t *testing.T, ctx context.Context, bin string, f *protocolFixture, previous string, raw []byte, uiSender bool) *renewalTransferFixture {
	t.Helper()
	chrome := os.Getenv("HAPPY_PAIRED_CHROMIUM_BIN")
	if chrome == "" {
		t.Skip("real Chromium is required for managed receiving enrollment")
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("owned fixture mode")
	}
	active, sender := filepath.Join(dir, "site"), filepath.Join(dir, "sender")
	for _, d := range []string{active, sender, filepath.Join(sender, "guard")} {
		if os.Mkdir(d, 0700) != nil {
			t.Fatal("owned fixture directory")
		}
	}
	pair := filepath.Join(active, "pair.json")
	if os.WriteFile(pair, raw, 0600) != nil {
		t.Fatal("owned management fixture material")
	}
	ownedDNS01EnrollNative(t, bin, dir, active)
	var leafInput map[string]string
	if json.Unmarshal(raw, &leafInput) != nil {
		t.Fatal("owned management pair decode")
	}
	block, _ := pem.Decode([]byte(leafInput["certificatePEM"]))
	if block == nil {
		t.Fatal("owned leaf unavailable")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	recvBind, _ := pairedWebsiteListen(t)
	publicBind, publicPort := pairedWebsiteListen(t)
	service := "https://owned.test:" + publicPort
	endpoint := "https://" + recvBind
	siteArgs := []string{"--data=" + active, "--listen=" + publicBind, "--management-origin=" + service, "--management-tls-input=" + pair, "--management-tls-reload"}
	start := func() pairedWebsiteFixtureProc { return startPairedWebsiteFixture(t, ctx, bin, dir, siteArgs...) }
	site := start()
	client := pairedWebsiteFixtureClient(t, publicBind, f.issuerRoots, "owned.test:"+publicPort)
	probe := func() string { return pairedWebsiteObserve(client, service+"/health/ready", "") }
	wait := func(expected string) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(45 * time.Millisecond) {
			if probe() == expected {
				return
			}
		}
		t.Fatal("native receiver did not serve the expected certificate")
	}
	type transport struct {
		identity    string
		pub         string
		ca          string
		fingerprint string
		identityTLS tls.Certificate
	}
	senderIdentity := func(name string, serial int64) transport {
		t.Helper()
		k := key(t)
		now := time.Now()
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, f.root, k.Public(), f.rootKey)
		if err != nil {
			t.Fatal(err)
		}
		kp, pp := pairedWebsiteKeyPEM(t, k), pairedWebsiteCertPEM(der)
		ip := filepath.Join(sender, name+".json")
		ownedDNS01WitnessJSON(t, ip, map[string]string{"certificatePEM": pp, "privateKeyPEM": kp})
		tlsPair, err := tls.X509KeyPair([]byte(pp), []byte(kp))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		return transport{ip, pp, pairedWebsiteCertPEM(f.root.Raw), hex.EncodeToString(sum[:]), tlsPair}
	}
	newIdentity := senderIdentity("replacement", 714)
	var oldIdentity transport
	if !uiSender {
		oldIdentity = senderIdentity("original", 713)
	}
	browser := func(action string, identity transport, want string) receiverInvitation {
		t.Helper()
		script, err := filepath.Abs("../../web/tests/paired-renewal-browser.mjs")
		if err != nil {
			t.Fatal(err)
		}
		in, out := filepath.Join(dir, "browser-input.json"), filepath.Join(dir, "browser-"+identity.fingerprint[:10]+".json")
		ownedDNS01WitnessJSON(t, in, map[string]string{"serverSPKI": base64.StdEncoding.EncodeToString(spki[:]), "endpoint": endpoint,
			"label": "接收端 A", "senderCertificate": identity.pub, "senderCA": identity.ca,
			"senderFingerprint": identity.fingerprint, "previousLeaf": want, "output": out})
		cmd := exec.CommandContext(ctx, "node", script, chrome, service, dir, in, "managed-"+action)
		log, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("managed receiver browser %s: %v %s", action, err, log)
		}
		t.Log(strings.TrimSpace(string(log)))
		var invite receiverInvitation
		if action == "enable" {
			data, err := os.ReadFile(out)
			if err != nil || json.Unmarshal(data, &invite) != nil || invite.Version != 3 || invite.Previous != want ||
				invite.Endpoint != endpoint || invite.Bind != recvBind || invite.SiteOrigin != service || invite.Label != "接收端 A" ||
				strings.Contains(string(data), "PRIVATE KEY") || len(invite.Grant) != 64 {
				t.Fatal("incomplete or unsafe receiver invitation")
			}
		}
		return invite
	}
	// Direct probes are to the same exact owned endpoint, with independent TLS trust and proof.
	status := func(q receiverInvitation, id transport) (string, error) {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(q.CA)) {
			t.Fatal("bad generated receiver CA")
		}
		tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots,
			Certificates: []tls.Certificate{id.identityTLS}, VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 {
					return ErrDenied
				}
				v := sha256.Sum256(s.PeerCertificates[0].Raw)
				if hex.EncodeToString(v[:]) != q.Peer {
					return ErrDenied
				}
				return nil
			}}}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, q.Endpoint+"/v3/public-certificate", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Happy-Previous-Leaf", q.Previous)
		req.Header.Set("Happy-Leaf", strings.Repeat("3", 64))
		req.Header.Set("Happy-Renewal-Generation", "1")
		req.Header.Set("Happy-Renewal-Grant", q.Grant)
		res, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return "", ErrDenied
		}
		var s struct{ Phase string }
		err = json.NewDecoder(res.Body).Decode(&s)
		return s.Phase, err
	}
	wait(previous)
	// Neither attempting to read the management API anonymously nor merely
	// starting the native app may create a paired receiver or disclose a grant.
	if c, e := net.DialTimeout("tcp4", recvBind, 100*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("receiver bound before an owner decision")
	}
	response, err := client.Get(service + "/api/http/tls/managed-receiver")
	if err != nil || response.StatusCode != 401 {
		t.Fatal("receiver management API allowed anonymous access", err)
	}
	response.Body.Close()
	var first receiverInvitation
	var profile string
	checkFirst := func() {
		t.Helper()
		if phase, err := status(first, oldIdentity); err != nil || (phase != "awaiting-window" && phase != "ready") {
			t.Fatal("enrolled transport is not operational", phase, err)
		}
		if _, err := status(first, newIdentity); err == nil {
			t.Fatal("unapproved transport identity was admitted")
		}
	}
	if !uiSender {
		first = browser("enable", oldIdentity, previous)
		checkFirst()
		cafile := filepath.Join(sender, "receiver-ca.pem")
		if os.WriteFile(cafile, []byte(first.CA), 0600) != nil {
			t.Fatal("owned receiver trust staging")
		}
		profile = filepath.Join(sender, "profile.json")
		ownedDNS01WitnessJSON(t, profile, map[string]any{"version": 3, "endpoint": first.Endpoint, "bind": first.Bind, "transportInput": oldIdentity.identity,
			"peerCA": cafile, "peerFingerprint": first.Peer, "siteOrigin": first.SiteOrigin, "previousLeaf": first.Previous,
			"guardDirectory": filepath.Join(sender, "guard"), "grant": first.Grant, "expires": first.Expires, "label": first.Label})
	}
	register := func(manager, data string) {
		t.Helper()
		run := func(mode string, body map[string]string) {
			t.Helper()
			script, err := filepath.Abs("../../web/tests/paired-renewal-browser.mjs")
			if err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(dir, mode+".json")
			ownedDNS01WitnessJSON(t, input, body)
			out, err := exec.CommandContext(ctx, "node", script, chrome, manager, dir, input, "sender-"+mode).CombinedOutput()
			if err != nil {
				t.Fatalf("sender UI %s: %v %s", mode, err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		}
		pub := filepath.Join(dir, "sender-public.json")
		run("generate", map[string]string{"output": pub})
		contents, err := os.ReadFile(pub)
		var material map[string]string
		if err != nil || json.Unmarshal(contents, &material) != nil || strings.Contains(string(contents), "PRIVATE KEY") {
			t.Fatal("invalid observed sender public identity")
		}
		block, _ := pem.Decode([]byte(material["cert"]))
		if block == nil {
			t.Fatal("pending sender cert absent")
		}
		fingerprint := sha256.Sum256(block.Bytes)
		// This synthetic witness inspects its own sender's private files only to
		// challenge the receiver with the exact old identity after re-pair.
		// The browser exchanges only public certificates and a bounded grant.
		root := filepath.Join(data, "tls-peer-sender")
		contents, err = os.ReadFile(filepath.Join(root, "selection.json"))
		var selection struct{ Identity string }
		if err != nil || json.Unmarshal(contents, &selection) != nil || selection.Identity == "" {
			t.Fatal("sender did not persist identity")
		}
		contents, err = os.ReadFile(filepath.Join(root, selection.Identity, "identity.json"))
		var private map[string]string
		if err != nil || json.Unmarshal(contents, &private) != nil {
			t.Fatal("witness cannot load owned sender fixture")
		}
		key, err := tls.X509KeyPair([]byte(private["certificatePEM"]), []byte(private["privateKeyPEM"]))
		if err != nil {
			t.Fatal(err)
		}
		oldIdentity = transport{"", material["cert"], material["ca"], hex.EncodeToString(fingerprint[:]), key}
		first = browser("enable", oldIdentity, previous)
		checkFirst()
		wire, err := json.Marshal(first)
		if err != nil {
			t.Fatal(err)
		}
		run("pair", map[string]string{"invitation": string(wire), "peer": first.Peer})
	}
	if !uiSender {
		register = nil
	}
	restart := func(want string) { site.stop(); site = start(); wait(want) }
	return &renewalTransferFixture{
		profile: profile, probe: probe, restart: restart, register: register,
		complete: func(want string) {
			browser("revoke", oldIdentity, want)
			restart(want)
			if c, e := net.DialTimeout("tcp4", recvBind, 100*time.Millisecond); e == nil {
				c.Close()
				t.Fatal("revoked listener came back after restart")
			}
			second := browser("enable", newIdentity, want)
			if second.Peer == first.Peer || second.Grant == first.Grant {
				t.Fatal("replacement reused withdrawn authority")
			}
			if _, err := status(second, oldIdentity); err == nil {
				t.Fatal("repaired receiver accepted the withdrawn sending identity")
			}
			if phase, err := status(second, newIdentity); err != nil || (phase != "awaiting-window" && phase != "ready") {
				t.Fatal("replacement cannot use actual live receiver predecessor", phase, err)
			}
			if probe() != want {
				t.Fatal("replacement changed the serving certificate")
			}
		},
		checkKey: func() {
			raw, err := os.ReadFile(pair)
			var rewritten map[string]string
			if err != nil || json.Unmarshal(raw, &rewritten) != nil || rewritten["privateKeyPEM"] == "" || rewritten["privateKeyPEM"] != leafInput["privateKeyPEM"] {
				t.Fatal("receiver changed its private key")
			}
		},
	}
}
