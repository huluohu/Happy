//go:build linux

package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/identity"
)

func TestNativeAutoRenewalProcessOwnedCA(t *testing.T) {
	binary := os.Getenv("HAPPY_NATIVE_AUTO_ACME_BINARY")
	if binary == "" {
		t.Skip("exact native application binary required")
	}
	for _, mode := range []string{"completed", "acknowledgement-lost", "withdrawn"} {
		t.Run(mode, func(t *testing.T) { nativeAutoRenewalProcess(t, binary, mode) })
	}
}

func TestNativeRollingAutoRenewalProcessOwnedCA(t *testing.T) {
	binary := os.Getenv("HAPPY_NATIVE_AUTO_ACME_BINARY")
	if binary == "" {
		t.Skip("exact native application binary required")
	}
	for _, mode := range []string{"rolling-completed", "rolling-unknown"} {
		t.Run(mode, func(t *testing.T) { nativeAutoRenewalProcess(t, binary, mode) })
	}
}

func TestNativeSiteACMERenewalProcessOwnedCA(t *testing.T) {
	binary := os.Getenv("HAPPY_NATIVE_AUTO_ACME_BINARY")
	if binary == "" {
		t.Skip("exact native application binary required")
	}
	for _, mode := range []string{"website-completed", "website-unknown", "website-rolling"} {
		t.Run(mode, func(t *testing.T) { nativeAutoRenewalProcess(t, binary, mode) })
	}
}

func TestNativeSharedFrontendACMEProcessOwnedCA(t *testing.T) {
	binary := os.Getenv("HAPPY_NATIVE_AUTO_ACME_BINARY")
	if binary == "" {
		t.Skip("exact native executable required")
	}
	for _, mode := range []string{"shared-completed", "shared-unknown"} {
		t.Run(mode, func(t *testing.T) { nativeAutoRenewalProcess(t, binary, mode) })
	}
}
func TestNativeSharedFrontendACMEColdRestoreOwnedCA(t *testing.T) {
	binary := os.Getenv("HAPPY_NATIVE_AUTO_ACME_BINARY")
	if binary == "" {
		t.Skip("exact native executable required")
	}
	nativeAutoRenewalProcess(t, binary, "shared-cold-restore")
}

func nativeAutoRenewalProcess(t *testing.T, binary, mode string) {
	rolling := mode == "rolling-completed" || mode == "rolling-unknown" || mode == "website-rolling"
	site := mode == "website-completed" || mode == "website-unknown" || mode == "website-rolling"
	coldRestore := mode == "shared-cold-restore"
	shared := coldRestore || mode == "shared-completed" || mode == "shared-unknown"
	var upstream *httptest.Server
	if site {
		upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/owned-site" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Forwarded-Host") != "" {
				t.Error("website dispatch exceeded configured request scope")
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Set-Cookie", "owned-origin-cookie=should-not-escape")
			_, _ = io.WriteString(w, "owned website bytes")
		}))
		defer upstream.Close()
	}
	budget := 40 * time.Second
	startup, waitForOrder := 4*time.Second, 22*time.Second
	composeWitness := shared && os.Getenv("HAPPY_NATIVE_ACME_COMPOSE_WITNESS") == "1"
	// Keep the pre-due checks observable even through a cold container start.
	// Only the test certificate lifetime and test wait budget change.
	if composeWitness {
		budget, startup, waitForOrder = 95*time.Second, 12*time.Second, 55*time.Second
	}
	if rolling {
		budget = 130 * time.Second
	} else if coldRestore {
		budget = 70 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	address := func() string {
		t.Helper()
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		return l.Addr().String()
	}
	http01 := address()
	runner, f, oldVault, prior, _ := freshRunFixture(t)
	origin := runner.data.grant.origin
	f.mu.Lock()
	f.distinctOrders = true
	f.firstLifetime = 111 * time.Second
	if composeWitness {
		f.firstLifetime = 135 * time.Second
	}
	f.omitRenewedRoot = true
	if rolling {
		// The first enrolled leaf expires before the second due window;
		// archive evidence cannot be confused with live TLS eligibility.
		f.renewedLifetimes = []time.Duration{150 * time.Second, 5 * time.Minute}
	}
	if mode == "rolling-unknown" {
		f.dropAcceptedOrderNumber = 3
	}
	f.renewalChallenge = &httptest.Server{URL: "http://" + http01}
	if mode == "acknowledgement-lost" || mode == "website-unknown" || mode == "shared-unknown" {
		f.dropAcceptedOrderNumber = 2
	}
	f.mu.Unlock()
	oldVault.mu.Lock()
	payload, e := oldVault.decrypt()
	oldVault.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	// Export only the synthetic fixture's leaf, as the real installed HTTPS
	// process already has its own TLS key file. Do not copy the ACME account key.
	var pk []byte
	for _, item := range payload.Items {
		if item.Ref.ID == origin.LeafRef {
			pk = append([]byte(nil), item.PKCS8...)
		}
	}
	clearACMEPayload(&payload)
	defer clear(pk)
	if len(pk) == 0 {
		t.Fatal("missing fixture TLS key")
	}
	if _, e = runner.run(ctx); e != nil {
		t.Fatal("owned original issuer", e)
	}
	result, e := prior.Result(ctx)
	if e != nil {
		t.Fatal(e)
	}
	history, e := prior.HistoryStore().Load(ctx, origin.Intent.ID)
	if e != nil {
		t.Fatal(e)
	}
	binding := oldVault.binding
	approval := acmeissuer.RenewalResumeApproval{PreviousID: origin.Intent.ID, HistorySHA256: acmeVaultHash(history),
		PreviousFingerprint: result.Fingerprint, ID: NewID(), NextLeafSPKI: result.LeafSPKI,
		Binding: acmeissuer.Binding{Owner: origin.Intent.Binding.Owner, Session: "native-one-window", Revision: origin.Intent.Binding.Revision + 1}}
	clear(history)
	nextDir, nextMaster, _ := acmeVaultFixture(t)
	next, e := CreateACMEVault(nextDir, nextMaster, binding)
	if e != nil {
		t.Fatal(e)
	}
	defer next.Close()
	const install = "native-auto-only"
	if _, e = next.EnableRecoveryStore(binding, install); e != nil {
		t.Fatal(e)
	}
	next.Close()
	oldDir, oldMaster := oldVault.path, oldVault.masterPath
	oldVault.Close()
	intent := origin.Intent
	intent.ID, intent.Purpose, intent.Binding, intent.PreviousFingerprint = approval.ID, "renew", approval.Binding, approval.PreviousFingerprint
	policy := NativeResumedACMERenewalRecovery{Version: 2, Binding: binding, Intent: intent, Approval: approval,
		Predecessor: NativeACMERenewalStoreRef{Vault: oldDir, Master: oldMaster, Installation: origin.Owner.Installation},
		Renewal:     NativeACMERenewalStoreRef{Vault: nextDir, Master: nextMaster, Installation: install}, ExpiresAt: time.Now().UTC().Add(time.Hour)}
	root := t.TempDir()
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	inputPath, policyPath, data := filepath.Join(root, "management.json"), filepath.Join(root, "approval.json"), filepath.Join(root, "data")
	if e = os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	put := func(path string, body any) {
		t.Helper()
		raw, e := json.Marshal(body)
		defer clear(raw)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if rolling {
		put(policyPath, nativeRollingACMEPolicy{Version: 3, First: policy, SecondID: "approved-second-window"})
	} else {
		put(policyPath, policy)
	}
	if _, e = PinNativeAutoACMERenewal(policyPath, http01); e != nil {
		raw, read := readLocalPrivateInput(policyPath, nativeACMERecoveryLimit)
		parsed, ok := decodeNativeResumedACMERecovery(raw, time.Now())
		t.Fatalf("fixture cannot pin its private authority: %v read=%v canonical=%t decode=%t host count=%d", e, read, acmeRecoveryCanonical(raw, &parsed), ok, len(parsed.Intent.Names))
	}
	var pemChain bytes.Buffer
	for _, der := range result.Chain {
		if e = pem.Encode(&pemChain, &pem.Block{Type: "CERTIFICATE", Bytes: der}); e != nil {
			t.Fatal(e)
		}
	}
	if key, e := x509.ParsePKCS8PrivateKey(pk); e != nil || acmeVaultSPKI(key.(*ecdsa.PrivateKey).Public()) != intent.LeafSPKI {
		t.Fatal("unexpected synthetic leaf", e)
	}
	put(inputPath, map[string]string{"certificatePEM": pemChain.String(), "privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))})
	passwordPolicy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned native ACME test","license":"CC0","entries":["synthetic blocked value"]}`))
	if e != nil {
		t.Fatal(e)
	}
	state, e := OpenLocalIdentity(filepath.Join(data, "state.json"), passwordPolicy)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := state.Preview(LocalIdentityDraft{Operation: "initialize", Username: "native-acme-owner", DisplayName: "Owned fixture"}, "synthetic native fixture credential for actual renewal")
	if e == nil {
		_, e = state.Execute(plan.ID, true)
	}
	state.Close()
	if e != nil {
		t.Fatal(e)
	}
	bind := address()
	_, port, _ := net.SplitHostPort(bind)
	siteFile := filepath.Join(root, "website.json")
	sharedListen := address()
	var witness *sharedNativeACMEWitness
	mapping := ""
	if shared && (coldRestore || os.Getenv("HAPPY_NATIVE_ACME_MAPPING_WITNESS") == "1") {
		mapping = filepath.Join(root, "consumer")
		if e = os.Mkdir(mapping, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if shared {
		witness = seedSharedNativeACMEWitness(t, filepath.Join(data, "state.json"), sharedListen, inputPath, policyPath, http01, pemChain.String(), pk, f, result.Fingerprint, siteFile, mapping)
	}

	if site {
		put(siteFile, map[string]any{"version": 1, "listen": bind, "origin": "https://owned.test:" + port,
			"upstream": upstream.Listener.Addr().String(), "tlsInput": inputPath, "renewalPolicy": policyPath, "http01": http01})
	}
	start := func() func() {
		t.Helper()
		log, e := os.CreateTemp(root, "native-*.log")
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, binary, "--data="+data, "--listen="+bind, "--management-origin=https://owned.test:"+port,
			"--management-tls-input="+inputPath, "--management-acme-recover="+policyPath, "--management-acme-renew-http01="+http01)
		if site {
			cmd = exec.CommandContext(ctx, binary, "site-acme", "--profile", siteFile)
		}
		if shared {
			cmd = exec.CommandContext(ctx, binary, "--data="+data, "--listen="+bind, "--frontend-acme-profile="+siteFile)
		}
		cmd.Dir = root
		cmd.Stdout, cmd.Stderr = log, log
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			if shared {
				witness.closeWarm()
			}
			_ = cmd.Process.Signal(os.Interrupt)
			_ = cmd.Wait()
			_ = log.Close()
			if t.Failed() {
				b, _ := os.ReadFile(log.Name())
				t.Log(string(b))
			}
		}
		t.Cleanup(stop)
		return stop
	}
	observe := func() string {
		if shared {
			return witness.observe()
		}

		c, e := tls.DialWithDialer(&net.Dialer{Timeout: 350 * time.Millisecond}, "tcp4", bind, &tls.Config{ServerName: "owned.test", RootCAs: f.issuerRoots, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true})
		if e != nil {
			return ""
		}
		defer c.Close()
		s := c.ConnectionState()
		if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
			return ""
		}
		if site {
			tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "owned.test", RootCAs: f.issuerRoots, MinVersion: tls.VersionTLS12},
				DialContext: func(q context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: time.Second}).DialContext(q, "tcp4", bind)
				}}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: time.Second}
			req, _ := http.NewRequest(http.MethodGet, "https://owned.test:"+port+"/owned-site", nil)
			req.Header.Set("Cookie", "private-owned-test-sentinel=true")
			req.Header.Set("Authorization", "Bearer owned-test-sentinel")
			req.Header.Set("X-Forwarded-Host", "rejected.test")
			response, err := client.Do(req)
			if err != nil {
				return ""
			}
			body, err := io.ReadAll(io.LimitReader(response.Body, 128))
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || string(body) != "owned website bytes" || response.Header.Get("Set-Cookie") != "" {
				return ""
			}
		}
		return certificateHash(s.PeerCertificates[0].Raw)
	}
	counts := func() (initial, orders, checks int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.accountPosts, f.orders, f.checks
	}
	wait := func(why string, within time.Duration, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(within); time.Now().Before(end); {
			if ok() {
				return
			}
			time.Sleep(75 * time.Millisecond)
		}
		a, b, c := counts()
		t.Fatalf("%s; observed CA account/order/challenge %d/%d/%d", why, a, b, c)
	}
	contacts := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.n }
	beforeContact := contacts()
	stop := start()
	wait("original HTTPS did not start", startup, func() bool { return observe() == result.Fingerprint })
	var mappedTLS func() string
	if mapping != "" {
		wait("initial mapped pair unavailable", 4*time.Second, func() bool { return readMappedFixturePair(mapping) == result.Fingerprint })
		mappedTLS = startMappedACMEConsumer(t, ctx, mapping, f.issuerRoots)
		wait("independent mapped HTTPS listener did not serve original leaf", 4*time.Second, func() bool { return mappedTLS() == result.Fingerprint })
	}
	origLeaf, e := x509.ParseCertificate(result.Chain[0])
	if e != nil {
		t.Fatal(e)
	}
	window := observedCertificateRenewalWindow(origLeaf, time.Now())
	if window == nil || time.Until(window.StartsAt) < 2*time.Second {
		t.Fatal("fixture did not observe pre-due management traffic")
	}
	_, orders, checks := counts()
	if orders != 1 || checks != 1 || contacts() != beforeContact {
		t.Fatal("pre-due CA contact", orders, checks)
	}
	if l, e := net.DialTimeout("tcp4", http01, 175*time.Millisecond); e == nil {
		l.Close()
		t.Fatal("the challenge listener opened before the due window")
	}
	if shared {
		witness.openWarm(t)
	}
	if mode == "withdrawn" {
		if e = os.Remove(policyPath); e != nil {
			t.Fatal(e)
		}
		time.Sleep(time.Until(window.StartsAt) + time.Second)
		_, orders, checks = counts()
		if orders != 1 || checks != 1 || observe() != result.Fingerprint {
			t.Fatal("withdrawn authority generated effects", orders, checks)
		}
		return
	}
	if mode == "acknowledgement-lost" || mode == "website-unknown" || mode == "shared-unknown" {
		wait("real Happy never submitted due order", waitForOrder, func() bool { _, o, _ := counts(); return o == 2 })
		time.Sleep(450 * time.Millisecond)
		if observe() != result.Fingerprint {
			t.Fatal("unknown order changed served leaf")
		}
		if mapping != "" && (readMappedFixturePair(mapping) != result.Fingerprint || mappedFixtureGenerations(mapping) != 1 || mappedTLS() != result.Fingerprint) {
			t.Fatal("unknown order changed the mapped pair or produced another generation")
		}
		stop()
		if mapping != "" && mappedTLS() != result.Fingerprint {
			t.Fatal("independent consumer lost original leaf while producer stopped")
		}
		status, e := exec.CommandContext(ctx, binary, "acme-renewal-outcome", "--policy", policyPath).Output()
		if e != nil || !bytes.Contains(status, []byte("order-outcome-unknown")) {
			t.Fatal("durable unknown outcome unavailable to operator", e)
		}
		stop = start()
		defer stop()
		wait("restart did not retain predecessor", startup, func() bool { return observe() == result.Fingerprint })
		time.Sleep(time.Second)
		a, o, c := counts()
		if a != 1 || o != 2 || c != 1 {
			t.Fatal("unknown original order was replayed", a, o, c)
		}
		if mapping != "" && (readMappedFixturePair(mapping) != result.Fingerprint || mappedFixtureGenerations(mapping) != 1 || mappedTLS() != result.Fingerprint) {
			t.Fatal("restart changed the mapped pair after an unknown order")
		}
		if shared {
			stop()
			witness.checkNoProfile(t, filepath.Join(data, "state.json"))
		}
		return
	}
	var renewed string
	wait("Happy process did not serve the renewed leaf", waitForOrder, func() bool { renewed = observe(); return renewed != "" && renewed != result.Fingerprint })
	a, o, c := counts()
	if a != 1 || o != 2 || c != 2 {
		t.Fatal("expected one existing-account renewal and one actual HTTP-01", a, o, c)
	}
	if mapping != "" {
		wait("approved renewed leaf and key were not mapped", 4*time.Second, func() bool { return readMappedFixturePair(mapping) == renewed })
		wait("independent mapped HTTPS listener did not serve renewed leaf", 4*time.Second, func() bool { return mappedTLS() == renewed })
		oldDir := filepath.Join(mapping, "pair-"+result.Fingerprint)
		old, oldErr := tls.LoadX509KeyPair(filepath.Join(oldDir, "fullchain.pem"), filepath.Join(oldDir, "privkey.pem"))
		if oldErr != nil || certificateHash(old.Certificate[0]) != result.Fingerprint || mappedFixtureGenerations(mapping) != 2 {
			t.Fatal("existing mapped reader lost the previous pair")
		}
	}
	stop()
	if mapping != "" && mappedTLS() != renewed {
		t.Fatal("independent consumer lost renewed leaf while producer stopped")
	}
	stop = start()
	defer stop()
	wait("restart did not serve the committed renewed leaf", startup, func() bool { return observe() == renewed })
	time.Sleep(time.Second)
	a, o, c = counts()
	if a != 1 || o != 2 || c != 2 {
		t.Fatal("completed order was replayed", a, o, c)
	}
	if mapping != "" {
		wait("restart did not retain the approved mapped pair", 4*time.Second, func() bool { return readMappedFixturePair(mapping) == renewed })
		if mappedFixtureGenerations(mapping) != 2 || mappedTLS() != renewed {
			t.Fatal("restart changed the independent consumer or added another generation")
		}
	}
	if coldRestore {
		stop()
		priorContacts := contacts()
		checkNativeACMEColdRestore(t, ctx, binary, root, data, mapping, renewed, witness, f.issuerRoots)
		if contacts() != priorContacts {
			t.Fatal("cold restore implicitly contacted the CA")
		}
		return
	}
	if !rolling {
		if shared {
			stop()
			witness.checkNoProfile(t, filepath.Join(data, "state.json"))
		}
		return
	}
	activeRaw, e := os.ReadFile(inputPath)
	if e != nil {
		t.Fatal(e)
	}
	_, currentKey, chain, e := managementTLSMaterial(activeRaw, "owned.test")
	clear(activeRaw)
	clear(currentKey)
	if e != nil || len(chain) == 0 || certificateHash(chain[0].Raw) != renewed {
		t.Fatal("slot one did not persist as the active predecessor", e)
	}
	secondWindow := observedCertificateRenewalWindow(chain[0], time.Now())
	if secondWindow == nil || !secondWindow.StartsAt.After(origLeaf.NotAfter) {
		t.Fatal("fixture must exercise expiry of first archived certificate")
	}
	if mode == "rolling-unknown" {
		wait("second window never ordered", 55*time.Second, func() bool { _, o, _ := counts(); return o == 3 })
		time.Sleep(650 * time.Millisecond)
		if observe() != renewed {
			t.Fatal("unknown second outcome changed the served B leaf")
		}
		stop()
		verifyNativeRollingOutcome(t, ctx, binary, policyPath, renewed, "", "order-outcome-unknown")
		stop = start()
		defer stop()
		wait("second ambiguous restart did not retain B", 4*time.Second, func() bool { return observe() == renewed })
		time.Sleep(850 * time.Millisecond)
		a, o, c := counts()
		if a != 1 || o != 3 || c != 2 {
			t.Fatal("ambiguous second order was repeated", a, o, c)
		}
		return
	}
	var third string
	wait("second due window did not complete with a distinct certificate", 55*time.Second, func() bool {
		third = observe()
		return third != "" && third != renewed && third != result.Fingerprint
	})
	a, o, c = counts()
	if a != 1 || o != 3 || c != 3 {
		t.Fatal("expected one account, three orders and three actual validations", a, o, c)
	}
	stop()
	stop = start()
	defer stop()
	wait("restart after both renewals did not retain C", 4*time.Second, func() bool { return observe() == third })
	time.Sleep(850 * time.Millisecond)
	a, o, c = counts()
	if a != 1 || o != 3 || c != 3 {
		t.Fatal("completed second window was repeated", a, o, c)
	}
	// Reopen the final slot after its predecessor is no longer eligible for
	// live TLS. The sealed historical proof may link C, not re-serve B.
	stop()
	time.Sleep(max(0, time.Until(chain[0].NotAfter)) + 250*time.Millisecond)
	verifyNativeRollingOutcome(t, ctx, binary, policyPath, renewed, third, "issued")
	if a, o, c := counts(); a != 1 || o != 3 || c != 3 {
		t.Fatal("sealed leaf readback issued network effects", a, o, c)
	}
	stop = start()
	defer stop()
	wait("expired archived predecessor prevented correct C recovery", 5*time.Second, func() bool { return observe() == third })
	time.Sleep(650 * time.Millisecond)
	a, o, c = counts()
	if a != 1 || o != 3 || c != 3 {
		t.Fatal("archive inspection replayed a CA order", a, o, c)
	}
}

func verifyNativeRollingOutcome(t *testing.T, ctx context.Context, binary, policy, first, second, state string) {
	t.Helper()
	raw, err := exec.CommandContext(ctx, binary, "acme-renewal-outcome", "--policy", policy).Output()
	type evidence struct {
		Window     int    `json:"window"`
		State      string `json:"state"`
		OrderKnown bool   `json:"orderKnown"`
		LeafSHA256 string `json:"leafSHA256,omitempty"`
	}
	var got struct {
		evidence
		AutomaticRetryAllowed bool       `json:"automaticRetryAllowed"`
		Windows               []evidence `json:"windows"`
	}
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got.Windows) != 2 ||
		got.State != state || got.OrderKnown != (second != "") || got.LeafSHA256 != second || got.AutomaticRetryAllowed ||
		got.Windows[0] != (evidence{1, "issued", true, first}) ||
		got.Windows[1] != (evidence{2, state, second != "", second}) {
		t.Fatalf("sealed leaf readback did not identify the exact issued windows: %q (%v)", raw, err)
	}
}

type sharedNativeACMEWitness struct {
	address, neighbor string
	roots             *x509.CertPool
	warm              *tls.Conn
	reader            *bufio.Reader
}

func (w *sharedNativeACMEWitness) closeWarm() {
	if w.warm != nil {
		w.warm.Close()
		w.warm = nil
		w.reader = nil
	}
}
func (w *sharedNativeACMEWitness) dial(host string) (*tls.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp4", w.address,
		&tls.Config{ServerName: host, RootCAs: w.roots, MinVersion: tls.VersionTLS12})
}
func (w *sharedNativeACMEWitness) response(c *tls.Conn, r *bufio.Reader, host, content string) bool {
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_, port, _ := net.SplitHostPort(w.address)
	req, _ := http.NewRequest("GET", "https://"+net.JoinHostPort(host, port)+"/witness", nil)
	if req.Write(c) != nil {
		return false
	}
	res, e := http.ReadResponse(r, req)
	if e != nil {
		return false
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, 128))
	res.Body.Close()
	return e == nil && res.StatusCode == 200 && string(data) == content
}
func (w *sharedNativeACMEWitness) openWarm(t *testing.T) {
	var e error
	w.warm, e = w.dial("neighbor.test")
	if e != nil {
		t.Fatal(e)
	}
	w.reader = bufio.NewReader(w.warm)
	if !w.response(w.warm, w.reader, "neighbor.test", "neighbor-bytes") {
		t.Fatal("warm peer response missing")
	}
}
func (w *sharedNativeACMEWitness) fresh(host, mark string) string {
	c, e := w.dial(host)
	if e != nil {
		return ""
	}
	defer c.Close()
	s := c.ConnectionState()
	if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 || !w.response(c, bufio.NewReader(c), host, mark) {
		return ""
	}
	return certificateHash(s.PeerCertificates[0].Raw)
}
func (w *sharedNativeACMEWitness) observe() string {
	if w.fresh("neighbor.test", "neighbor-bytes") != w.neighbor {
		return ""
	}
	if w.warm != nil && !w.response(w.warm, w.reader, "neighbor.test", "neighbor-bytes") {
		return ""
	}
	return w.fresh("owned.test", "renewing-site-bytes")
}
func seedSharedNativeACMEWitness(t *testing.T, state, listen, tlsA, policy, http01, chainA string, pkA []byte, f *freshWireFixture, aLeaf, profile, mapping string) *sharedNativeACMEWitness {
	t.Helper()
	g, e := Open(state)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	p, e := g.AuthenticateIdentity("native-acme-owner", "synthetic native fixture credential for actual renewal", NewID())
	if e != nil {
		t.Fatal(e)
	}
	key := freshWireKey(t)
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(998), DNSNames: []string{"neighbor.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, f.root, &key.PublicKey, f.rootKey)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	chainB := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.root.Raw}))
	keyB := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
	tlsB := filepath.Join(filepath.Dir(profile), "neighbor-tls.json")
	raw, _ := json.Marshal(map[string]string{"certificatePEM": chainB, "privateKeyPEM": string(keyB)})
	if e = os.WriteFile(tlsB, raw, 0600); e != nil {
		t.Fatal(e)
	}
	clear(raw)
	_, port, _ := net.SplitHostPort(listen)
	for i, host := range []string{"owned.test", "neighbor.test"} {
		label := []string{"renewing-site-bytes", "neighbor-bytes"}[i]
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, label) }))
		t.Cleanup(up.Close)
		c, e := g.PreviewPublicCertificate(p, []string{"site-a-cert", "site-b-cert"}[i], []string{chainA, chainB}[i], true)
		if e != nil {
			t.Fatal(e)
		}
		if j, e := g.Execute(p, c.ID, NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal(j, e)
		}
		s := Spec{Kind: "http", Name: []string{"site-a-rule", "site-b-rule"}[i], Listen: listen, Target: up.Listener.Addr().String(), HTTPHost: net.JoinHostPort(host, port), Enabled: true}
		q, e := g.Preview(p, s)
		if e != nil {
			t.Fatal(e)
		}
		if j, e := g.Execute(p, q.ID, NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal(j, e)
		}
	}
	v, _ := g.Snapshot(p)
	a, e := g.StageFrontendTLSMaterial(p, "site-a-cert", v.Version, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkA}))
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.StageFrontendTLSMaterial(p, "site-b-cert", v.Version, keyB)
	if e != nil {
		t.Fatal(e)
	}
	review, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: listen, Version: v.Version, Enabled: true, Certificates: []FrontendTLSCertificateDraft{
		{Certificate: "site-a-cert", MaterialID: a.ID, Hosts: []string{"owned.test"}}, {Certificate: "site-b-cert", MaterialID: b.ID, Hosts: []string{"neighbor.test"}},
	}})
	if e != nil {
		t.Fatal(e)
	}
	if j, e := g.ExecuteFrontendTLS(p, review.ID, NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	bLeaf := certificateHash(der)
	siteA := map[string]string{"host": "owned.test", "leafSHA256": aLeaf, "tlsInput": tlsA, "renewalPolicy": policy, "http01": http01}
	if mapping != "" {
		siteA["mappingDirectory"] = mapping
	}
	raw, _ = json.Marshal(map[string]any{"version": 1, "listen": listen, "sites": []map[string]string{
		siteA,
		{"host": "neighbor.test", "leafSHA256": bLeaf, "tlsInput": tlsB},
	}})
	if e = os.WriteFile(profile, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return &sharedNativeACMEWitness{address: listen, neighbor: bLeaf, roots: f.issuerRoots}
}

func (w *sharedNativeACMEWitness) checkNoProfile(t *testing.T, state string) {
	t.Helper()
	g, e := Open(state)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if w.fresh("owned.test", "renewing-site-bytes") != "" || w.fresh("neighbor.test", "neighbor-bytes") != "" {
		t.Fatal("ordinary restart silently re-admitted private certificates")
	}
	if c, e := net.DialTimeout("tcp4", w.address, 300*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("ordinary restart opened a listener without native readmission")
	}
}

func readMappedFixturePair(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "current.json"))
	if err != nil {
		return ""
	}
	var p struct {
		Leaf string `json:"leafSHA256"`
		Pair string `json:"pair"`
	}
	if json.Unmarshal(raw, &p) != nil || !frontendHex(p.Leaf, 32) || p.Pair != "pair-"+p.Leaf {
		return ""
	}
	base := filepath.Join(dir, p.Pair)
	pair, err := tls.LoadX509KeyPair(filepath.Join(base, "fullchain.pem"), filepath.Join(base, "privkey.pem"))
	if err != nil || certificateHash(pair.Certificate[0]) != p.Leaf {
		return ""
	}
	return p.Leaf
}

func mappedFixtureGenerations(dir string) int {
	rows, err := os.ReadDir(dir)
	if err != nil {
		return -1
	}
	n := 0
	for _, row := range rows {
		if row.IsDir() && strings.HasPrefix(row.Name(), "pair-") {
			n++
		}
	}
	return n
}
