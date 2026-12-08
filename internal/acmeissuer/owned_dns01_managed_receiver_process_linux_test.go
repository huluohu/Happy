//go:build linux

package acmeissuer

import (
	"bytes"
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

func setupManagedRenewalTransferFixture(t *testing.T, ctx context.Context, bin string, f *protocolFixture, previous string, raw []byte, uiSender, containerReceiver bool) *renewalTransferFixture {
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
	if containerReceiver {
		pair = filepath.Join(active, "management-tls.json")
	}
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
	siteArgs := []string{"--data=" + active, "--listen=" + publicBind, "--management-origin=" + service, "--management-tls-input=" + pair}
	if containerReceiver {
		// The same management network admission and persisted TLS layout as the
		// ordinary HTTPS container. There are no feature-specific start flags.
		siteArgs = append(siteArgs, "--container-bind=0.0.0.0:"+publicPort, "--container-management-network=172.31.96.0/24")
	} else {
		siteArgs = append(siteArgs, "--management-tls-reload")
	}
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
	runSender := func(manager, mode string, body map[string]string) {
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
	readIdentity := func(manager, data, mode string) transport {
		t.Helper()
		pub := filepath.Join(dir, "sender-"+mode+"-public.json")
		runSender(manager, mode, map[string]string{"output": pub})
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
		// Private material stays in this owned test. It is read only so a
		// separate probe can see both the withdrawn and approved mTLS identities.
		root := filepath.Join(data, "tls-peer-sender")
		contents, err = os.ReadFile(filepath.Join(root, "selection.json"))
		var selection struct{ Identity, PendingIdentity string }
		if err != nil || json.Unmarshal(contents, &selection) != nil || selection.Identity == "" {
			t.Fatal("sender did not persist identity")
		}
		id := selection.Identity
		if mode == "rotate" {
			if selection.PendingIdentity == "" || selection.PendingIdentity == id {
				t.Fatal("rotation did not stage distinct authority")
			}
			id = selection.PendingIdentity
		}
		contents, err = os.ReadFile(filepath.Join(root, id, "identity.json"))
		var private map[string]string
		if err != nil || json.Unmarshal(contents, &private) != nil {
			t.Fatal("witness cannot load owned sender fixture")
		}
		key, err := tls.X509KeyPair([]byte(private["certificatePEM"]), []byte(private["privateKeyPEM"]))
		if err != nil || len(key.Certificate) == 0 || !bytes.Equal(key.Certificate[0], block.Bytes) {
			t.Fatal("browser did not export the staged sender certificate", err)
		}
		return transport{"", material["cert"], material["ca"], hex.EncodeToString(fingerprint[:]), key}
	}
	pairSender := func(manager string, v receiverInvitation) {
		t.Helper()
		wire, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		runSender(manager, "pair", map[string]string{"invitation": string(wire), "peer": v.Peer, "previousLeaf": v.Previous})
	}
	register := func(manager, data string) {
		t.Helper()
		oldIdentity = readIdentity(manager, data, "generate")
		first = browser("enable", oldIdentity, previous)
		checkFirst()
		pairSender(manager, first)
	}
	var replacement receiverInvitation
	replace := func(manager, data, want string, owner *http.Client) {
		t.Helper()
		rotated := readIdentity(manager, data, "rotate")
		if rotated.fingerprint == oldIdentity.fingerprint {
			t.Fatal("rotation re-used withdrawn sender identity")
		}
		browser("revoke", oldIdentity, want)
		replacement = browser("enable", rotated, want)
		if replacement.Peer == first.Peer || replacement.Grant == first.Grant {
			t.Fatal("receiver returned withdrawn authorization")
		}
		if _, err := status(replacement, oldIdentity); err == nil {
			t.Fatal("receiver accepted withdrawn sending identity")
		}
		if phase, err := status(replacement, rotated); err != nil || (phase != "ready" && phase != "awaiting-window") {
			t.Fatal("new identity cannot reach the receiver serving the verified predecessor", phase, err)
		}
		resp, err := owner.Get(manager + "/api/http/tls/managed-sender")
		if err != nil {
			t.Fatal(err)
		}
		var staged struct {
			Phase    string
			Revision uint64
		}
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&staged) != nil || staged.Phase != "replace-ready" {
			resp.Body.Close()
			t.Fatal("staged sender cannot be reviewed", staged)
		}
		resp.Body.Close()
		reject := func(invite receiverInvitation, revision uint64) {
			t.Helper()
			wire, _ := json.Marshal(invite)
			request, _ := json.Marshal(map[string]any{"action": "preview", "revision": revision, "invitation": string(wire)})
			req, _ := http.NewRequest("POST", manager+"/api/http/tls/managed-sender", bytes.NewReader(request))
			req.Header.Set("Origin", manager)
			req.Header.Set("Content-Type", "application/json")
			result, err := owner.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer result.Body.Close()
			if result.StatusCode < 400 || result.StatusCode >= 500 {
				t.Fatalf("invalid pairing was not explicitly refused: %d", result.StatusCode)
			}
		}
		stale := replacement
		stale.Previous = previous
		reject(stale, staged.Revision)
		retired := replacement
		retired.Grant = first.Grant
		reject(retired, staged.Revision)
		reject(replacement, staged.Revision-1)
		pairSender(manager, replacement)
	}
	if !uiSender {
		register = nil
	}
	restart := func(want string) { site.stop(); site = start(); wait(want) }
	return &renewalTransferFixture{
		profile: profile, probe: probe, restart: restart, register: register, replace: replace,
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
