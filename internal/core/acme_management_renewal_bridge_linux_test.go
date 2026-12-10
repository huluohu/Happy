//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/identity"
)

type bridgeTestAuthority func(acmeissuer.Intent) bool

func (a bridgeTestAuthority) Check(_ context.Context, i acmeissuer.Intent) error {
	if !a(i) {
		return acmeissuer.ErrDenied
	}
	return nil
}

type deniedWriteBridgeJournal []acmeissuer.Record

func (j deniedWriteBridgeJournal) Load(context.Context) ([]acmeissuer.Record, error) {
	return j, nil
}
func (j deniedWriteBridgeJournal) Save(context.Context, acmeissuer.Record) error {
	panic("restore must be read-only")
}

func TestVerifiedACMERenewalBridgeObtainsFingerprintAndActivates(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rootless bool
	}{{"root_in_response", false}, {"root_omitted_in_response", true}} {
		t.Run(tc.name, func(t *testing.T) {
			testManagementRenewalBridge(t, tc.rootless, false, false)
		})
	}
}

func TestNativeACMERecoveryStartsWithExpiredPredecessor(t *testing.T) {
	testManagementRenewalBridge(t, true, true, false)
}

func TestNativeACMEWatchActivatesSealedResultWithoutRestart(t *testing.T) {
	if os.Getenv("HAPPY_NATIVE_ACME_RECOVERY_WITNESS_BINARY") == "" {
		t.Skip("exact native application binary required")
	}
	testManagementRenewalBridge(t, true, false, true)
}

func testManagementRenewalBridge(t *testing.T, rootless, expire, watch bool) {
	t.Helper()
	f := newFreshWireFixture(t)
	f.omitRenewedRoot = rootless
	f.firstLifetime = 85 * time.Second
	if expire {
		f.firstLifetime = 70 * time.Second
	}
	broker := acmeissuer.NewBroker()
	f.challengeHost = "owned.test"
	f.challenge.Config.Handler = broker
	f.challenge.Start()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vaultPath, masterPath, vaultBinding := acmeVaultFixture(t)
	vault, err := CreateACMEVault(vaultPath, masterPath, vaultBinding)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	const installation = "native-renewal-witness"
	store, err := vault.EnableRecoveryStore(vaultBinding, installation)
	if err != nil {
		t.Fatal(err)
	}
	var previous string
	binding := acmeissuer.Binding{Owner: vaultBinding.Owner, Session: "live-operation", Revision: 1}
	selection := acmeRenewalJournalBinding{Binding: binding, FirstID: "owner-initial", RenewalID: "owner-renewal"}
	journal, err := openACMERenewalJournal(t.Context(), store, selection)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{f.challengeHost}
	authorize := bridgeTestAuthority(func(i acmeissuer.Intent) bool {
		return i.Binding == binding && slices.Equal(i.Names, names) &&
			((i.ID == "owner-initial" && i.Purpose == "issue" && i.PreviousFingerprint == "") ||
				(i.ID == "owner-renewal" && i.Purpose == "renew" && i.PreviousFingerprint != "" && i.PreviousFingerprint == previous))
	})
	trust := x509.NewCertPool()
	trust.AddCert(f.server.Certificate())
	account := freshWireKey(t)
	options := acmeissuer.Options{DirectoryURL: f.url("directory"), Address: f.server.Listener.Addr().String(),
		TransportRoots: trust, IssuerRoots: f.issuerRoots, AccountKey: account, Authority: authorize,
		Journal: journal, Broker: broker, Timeout: 5 * time.Second, MaxRequests: 32}
	c, err := acmeissuer.New(options)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	key := freshWireKey(t)
	first, err := c.Issue(t.Context(), acmeissuer.Request{ID: "owner-initial", Binding: binding, Names: names, LeafKey: key})
	if err != nil {
		t.Fatal(err)
	}
	previous = first.Fingerprint
	active := filepath.Join(dir, "active.json")
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var cert bytes.Buffer
	for _, der := range first.Chain {
		if err := pem.Encode(&cert, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(map[string]string{"certificatePEM": cert.String(),
		"privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))})
	clear(keyDER)
	if err != nil || os.WriteFile(active, raw, 0600) != nil {
		t.Fatal("initial TLS material could not be saved")
	}
	coldSeed := filepath.Join(dir, "cold-expiry-tls.json")
	if expire && os.WriteFile(coldSeed, raw, 0600) != nil {
		t.Fatal("write expired-predecessor seed")
	}
	clear(raw)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	origin := "https://" + net.JoinHostPort(names[0], port)
	managementTLS, err := LoadReloadableManagementTLS(active, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer managementTLS.Close()
	server.TLS = managementTLS.TLSConfig()
	server.StartTLS()
	defer server.Close()
	verify := func(want string) {
		t.Helper()
		conn, err := (&tls.Dialer{Config: &tls.Config{ServerName: names[0], RootCAs: f.issuerRoots, SessionTicketsDisabled: true}}).
			DialContext(t.Context(), "tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		s := conn.(*tls.Conn).ConnectionState()
		if s.DidResume || len(s.VerifiedChains) == 0 || len(s.PeerCertificates) == 0 {
			t.Fatal("fresh trusted TLS handshake required")
		}
		got := sha256.Sum256(s.PeerCertificates[0].Raw)
		if hex.EncodeToString(got[:]) != want {
			t.Fatalf("live certificate differs: %x", got)
		}
	}
	verify(previous)
	if _, err := managementTLS.ActivateVerifiedRenewal(previous, acmeissuer.VerifiedRenewal{}); err == nil {
		t.Fatal("empty proof activated")
	}

	// The one-attempt scheduling primitive invokes the real owned issuer
	// using A's authenticated lifetime, not a next fingerprint or file.
	firstLeaf, err := x509.ParseCertificate(first.Chain[0])
	if err != nil {
		t.Fatal(err)
	}
	window := observedCertificateRenewalWindow(firstLeaf, time.Now())
	if window == nil {
		t.Fatal("missing owned predecessor validity window")
	}
	schedule := nativeACMESchedule{due: window.StartsAt, expiry: firstLeaf.NotAfter}
	var receipt acmeissuer.VerifiedRenewal
	attempts := 0
	_, err = schedule.run(t.Context(), firstLeaf.NotAfter, time.Now, waitNativeACMESchedule, func() bool { return true },
		func(ctx context.Context) (bool, error) {
			attempts++
			var issueErr error
			receipt, issueErr = c.RenewVerifiedWhenDue(ctx, acmeissuer.Request{ID: "owner-renewal", Binding: binding, Names: names,
				LeafKey: key, PreviousFingerprint: previous})
			return false, issueErr
		})
	if err != nil || attempts != 1 {
		t.Fatal("owned schedule did not issue exactly once", attempts, err)
	}
	result, ok := receipt.ReplacementFor(previous)
	if !ok || result.Fingerprint == previous || len(result.Chain) == 0 {
		t.Fatal("receipt did not bind a distinct certificate")
	}
	if rootless && len(result.Chain) != 1 {
		t.Fatalf("owned CA must omit the trust anchor from the renewal response, got %d certificates", len(result.Chain))
	}
	if rootless && !expire && !watch {
		f.mu.Lock()
		requestsAtPublication := f.n
		f.mu.Unlock()
		checkAuthorizedRenewalPublicationBoundary(t, origin, active, previous, result, firstLeaf, verify)
		f.mu.Lock()
		publicationRequests := f.n - requestsAtPublication
		f.mu.Unlock()
		if publicationRequests != 0 {
			t.Fatal("publication admission contacted or retried the test CA")
		}
	}
	result.Chain[0][0] ^= 1
	records, err := journal.Load(t.Context())
	if err != nil || len(records) != 4 || records[2].Phase != "intent" || records[3].Phase != "issued" ||
		records[3].Fingerprint != result.Fingerprint {
		t.Fatal("verified receipt did not follow durable issuer evidence", err)
	}
	// Force one publication failure after issuance, before the active
	// material file changes. A fresh client must still see A. Retry only
	// the same opaque receipt, not the signing/CA operation.
	lock, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if applied, err := managementTLS.ActivateVerifiedRenewal(previous, receipt); err == nil || applied {
		t.Fatalf("publication unexpectedly broke the directory lock: %v %v", applied, err)
	}
	verify(previous)
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	// Stop the original issuer before reopening the persisted result. A
	// distinct journal handle must recover B without ever contacting the CA.
	c.Close()
	f.server.Close()
	f.challenge.Close()
	f.mu.Lock()
	caRequests := f.n
	f.mu.Unlock()
	receipt = acmeissuer.VerifiedRenewal{}
	publicDigest := func(key any) string {
		spki, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return certificateHash(spki)
	}
	intent := acmeissuer.Intent{Purpose: "renew", ID: "owner-renewal", Binding: binding, Names: names,
		DirectoryURL: f.url("directory"), Address: f.server.Listener.Addr().String(),
		PreviousFingerprint: previous, AccountSPKI: publicDigest(account.Public()), LeafSPKI: publicDigest(key.Public())}
	vault.Close()
	reopenedVault, err := OpenACMEVault(vaultPath, masterPath, vaultBinding)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedVault.Close()
	reopenedStore, err := reopenedVault.RecoveryStore(vaultBinding, installation)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := openACMERenewalJournal(t.Context(), reopenedStore, selection)
	if err != nil {
		t.Fatal(err)
	}
	if disk.Save(t.Context(), records[3]) == nil {
		t.Fatal("reopened vault gained a renewal journal writer")
	}
	options.Journal, options.Broker = disk, acmeissuer.NewBroker()
	if unexpected, initErr := acmeissuer.New(options); !errors.Is(initErr, acmeissuer.ErrUnknown) || unexpected != nil {
		t.Fatal("a reopened journal unexpectedly permits new issuance", initErr)
	}
	bad := intent
	bad.PreviousFingerprint = result.Fingerprint
	if _, err = acmeissuer.RestoreVerifiedRenewal(t.Context(), disk, authorize, bad, f.issuerRoots); err == nil {
		t.Fatal("a different predecessor recovered the issuance result")
	}
	// Reject revoked authority, the wrong pinned issuer, or any ambiguous,
	// incomplete, or altered journal history. None may publish B.
	deny := bridgeTestAuthority(func(acmeissuer.Intent) bool { return false })
	if _, err = acmeissuer.RestoreVerifiedRenewal(t.Context(), disk, deny, intent, f.issuerRoots); err == nil {
		t.Fatal("revoked owner authorization recovered certificate")
	}
	if _, err = acmeissuer.RestoreVerifiedRenewal(t.Context(), disk, authorize, intent, x509.NewCertPool()); err == nil {
		t.Fatal("wrong enrolled trust recovered certificate")
	}
	uncertain := records[3]
	uncertain.Phase, uncertain.RenewalChain, uncertain.Fingerprint = "unknown", "", ""
	altered := records[3]
	altered.RenewalChain = "[]"
	for _, scenario := range [][]acmeissuer.Record{
		records[:3],
		append(slices.Clone(records), uncertain),
		append(slices.Clone(records[:3]), altered),
		append(slices.Clone(records), records[3]),
	} {
		if _, e := acmeissuer.RestoreVerifiedRenewal(t.Context(), deniedWriteBridgeJournal(scenario), authorize, intent, f.issuerRoots); e == nil {
			t.Fatal("incomplete, uncertain, conflicting or altered journal recovered certificate")
		}
	}
	receipt, err = acmeissuer.RestoreVerifiedRenewal(t.Context(), disk, authorize, intent, f.issuerRoots)
	if err != nil {
		t.Fatal("issued receipt did not survive reopening the journal:", err)
	}
	// Reopen once more through the exact native startup recovery entry. The
	// already shut down provider must never see another CA request.
	reopenedVault.Close()
	policyDir := filepath.Join(t.TempDir(), "recovery-policy")
	if e := os.Mkdir(policyDir, 0700); e != nil {
		t.Fatal(e)
	}
	policyFile := filepath.Join(policyDir, "intent.json")
	certs := append([]byte(nil), cert.Bytes()...)
	publicChain := decodePublicPEMForPolicy(t, certs)
	policy := NativeACMERenewalRecovery{
		Version: 1, Vault: vaultPath, Master: masterPath, Binding: vaultBinding, Installation: installation,
		FirstID: selection.FirstID, Intent: intent, IssuerRoots: publicChain,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	savePolicy := func(p NativeACMERenewalRecovery) {
		t.Helper()
		raw, e := json.Marshal(p)
		if e != nil || os.WriteFile(policyFile, raw, 0600) != nil {
			t.Fatal("save native policy", e)
		}
	}
	expired := policy
	expired.ExpiresAt = time.Now().Add(-time.Second)
	savePolicy(expired)
	nativePath := os.Getenv("HAPPY_NATIVE_ACME_RECOVERY_WITNESS_BINARY")
	native := func(expected string) {}
	if nativePath != "" {
		native = makeNativeACMERecoveryProcess(t, nativePath, active, policyFile, names[0], f.issuerRoots)
		native(previous)
	}
	if ok, err := RestoreNativeManagementRenewal(t.Context(), policyFile, managementTLS); err == nil || ok {
		t.Fatal("expired native policy activated")
	}
	verify(previous)
	savePolicy(policy)
	if watch {
		pinned, e := PinNativeACMERenewalWatch(policyFile)
		if e != nil {
			t.Fatal("pin approved manifest", e)
		}
		savePolicy(expired)
		if applied, e := pinned.Try(t.Context(), managementTLS); applied || !errors.Is(e, ErrNativeACMEApprovalChanged) {
			t.Fatal("replaced manifest did not terminate the watch authorization")
		}
		verify(previous)
		savePolicy(policy)
		busy, e := OpenACMEVault(vaultPath, masterPath, vaultBinding)
		if e != nil {
			t.Fatal("hold genuine vault custody", e)
		}
		defer busy.Close()
		hot := makeNativeACMERecoveryProcess(t, nativePath, active, policyFile, names[0], f.issuerRoots,
			nativeACMEWatchWitness{next: result.Fingerprint, release: busy.Close})
		hot(previous)
		hot(result.Fingerprint)
	}
	native(result.Fingerprint)
	native(result.Fingerprint)
	if applied, err := RestoreNativeManagementRenewal(t.Context(), policyFile, managementTLS); err != nil || !applied {
		t.Fatalf("native owner recovery did not activate: %v %v", applied, err)
	}
	verify(result.Fingerprint)
	if applied, err := managementTLS.ActivateVerifiedRenewal(previous, receipt); err != nil || applied {
		t.Fatalf("consumed certificate proof did not converge: %v %v", applied, err)
	}
	reopened, err := LoadReloadableManagementTLS(active, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	readTLS, err := reopened.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: names[0]})
	if err != nil || len(readTLS.Certificate) == 0 {
		t.Fatal("cannot reopen durably activated certificate", err)
	}
	sum := sha256.Sum256(readTLS.Certificate[0])
	if hex.EncodeToString(sum[:]) != result.Fingerprint {
		t.Fatal("durable active leaf did not survive reload")
	}
	if expire {
		old, e := x509.ParseCertificate(first.Chain[0])
		if e != nil {
			t.Fatal(e)
		}
		timer := time.NewTimer(time.Until(old.NotAfter) + 100*time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-t.Context().Done():
			t.Fatal("expiry fixture interrupted")
		}
		if m, e := LoadReloadableManagementTLS(coldSeed, origin); e == nil || m != nil {
			t.Fatal("standard startup admitted expired TLS")
		}
		savePolicy(expired)
		if m, applied, re, fatal := LoadNativeManagementTLSWithRecovery(t.Context(), coldSeed, origin, policyFile); m != nil || applied || re == nil || fatal == nil {
			t.Fatal("stale proof staged or served a leaf")
		}
		if raw, e := os.ReadFile(coldSeed); e != nil {
			t.Fatal(e)
		} else {
			_, oldKey, chain, parseErr := managementTLSMaterial(raw, names[0])
			clear(oldKey)
			clear(raw)
			if parseErr != nil || certificateHash(chain[0].Raw) != previous {
				t.Fatal("failed recovery changed old input", parseErr)
			}
		}
		changed := policy
		changed.Intent.PreviousFingerprint = result.Fingerprint
		savePolicy(changed)
		if m, applied, re, fatal := LoadNativeManagementTLSWithRecovery(t.Context(), coldSeed, origin, policyFile); m != nil || applied || re == nil || fatal == nil {
			t.Fatal("changed predecessor lifted a closed receipt")
		}
		publicOnly := filepath.Join(policyDir, "unsealed-candidate.pem")
		var public bytes.Buffer
		for _, der := range result.Chain {
			_ = pem.Encode(&public, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}
		if e := os.WriteFile(publicOnly, public.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
		if ok, e := StageDueManagementTLSChain(origin, coldSeed, publicOnly, previous, result.Fingerprint); e == nil || ok {
			t.Fatal("certificate-only rotation accepted the expired predecessor without a verified receipt")
		}
		savePolicy(policy)
		if nativePath != "" {
			onExpired := makeNativeACMERecoveryProcess(t, nativePath, coldSeed, policyFile, names[0], f.issuerRoots)
			onExpired(result.Fingerprint)
			onExpired(result.Fingerprint)
		}
		m, applied, re, fatal := LoadNativeManagementTLSWithRecovery(t.Context(), coldSeed, origin, policyFile)
		if m == nil || !applied || re != nil || fatal != nil {
			t.Fatalf("expired A did not recover exact B: %v %v %v", applied, re, fatal)
		}
		defer m.Close()
		served, err := m.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: names[0]})
		if err != nil || certificateHash(served.Certificate[0]) != result.Fingerprint {
			t.Fatal("expired A was served or an unexpected B was selected", err)
		}
		t.Log("expired predecessor failed normal startup; native recovery admitted only the sealed newer certificate")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.orders != 2 || f.checks != 2 || f.finalizePosts != 2 || f.n != caRequests {
		t.Fatalf("unexpected CA effects: %d orders, %d checks, %d finalizes, %d requests after close", f.orders, f.checks, f.finalizePosts, f.n-caRequests)
	}
	t.Log("one due renewal, B derived from the issuer result, actual HTTP-01 and fresh management TLS observed, reopened encrypted native vault journal and B")
}

func decodePublicPEMForPolicy(t *testing.T, v []byte) [][]byte {
	t.Helper()
	chain, err := parsePublicCertificates(v)
	if err != nil || len(chain) < 2 || !chain[len(chain)-1].IsCA {
		t.Fatal("fixture missing issuer trust", err)
	}
	return [][]byte{chain[len(chain)-1].Raw}
}

type nativeACMEWatchWitness struct {
	next    string
	release func()
}

func makeNativeACMERecoveryProcess(t *testing.T, binary, originalTLS, recovery, serverName string, roots *x509.CertPool, watches ...nativeACMEWatchWitness) func(string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "native-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	input := filepath.Join(dir, "active-tls.json")
	old, e := os.ReadFile(originalTLS)
	if e != nil || os.WriteFile(input, old, 0600) != nil {
		t.Fatal("native TLS seed", e)
	}
	clear(old)
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"native recovery fixture","license":"CC0","entries":["fixture rejected phrase"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	draft, e := local.Preview(LocalIdentityDraft{Operation: "initialize", Username: "acme-owner", DisplayName: "ACME owner"}, "owned fixture recovery passphrase")
	if e == nil {
		_, e = local.Execute(draft.ID, true)
	}
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	dial := ln.Addr().String()
	_, port, _ := net.SplitHostPort(dial)
	ln.Close()
	origin := "https://" + net.JoinHostPort(serverName, port)
	return func(want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		args := []string{"--data=" + dir, "--listen=" + dial, "--management-origin=" + origin, "--management-tls-input=" + input,
			"--management-acme-recover=" + recovery}
		var watch nativeACMEWatchWitness
		if len(watches) == 1 {
			watch = watches[0]
			args = append(args, "--management-acme-watch")
		}
		cmd := exec.CommandContext(ctx, binary, args...)
		f, e := os.Create(filepath.Join(t.TempDir(), "native.log"))
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		cmd.Stdout, cmd.Stderr = f, f
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		defer func() {
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				cancel()
				<-done
			}
			if t.Failed() {
				b, _ := os.ReadFile(f.Name())
				t.Log(string(b))
			}
		}()
		start := time.Now()
		seenOld := false
		for {
			probe, stop := context.WithTimeout(ctx, 800*time.Millisecond)
			conn, e := (&tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: serverName, SessionTicketsDisabled: true}}).DialContext(probe, "tcp4", dial)
			stop()
			if e == nil {
				actual := conn.(*tls.Conn).ConnectionState()
				conn.Close()
				if actual.DidResume || len(actual.VerifiedChains) == 0 || len(actual.PeerCertificates) == 0 {
					t.Fatal("native process did not complete a fresh trusted handshake")
				}
				fingerprint := certificateHash(actual.PeerCertificates[0].Raw)
				if watch.next != "" && want != watch.next {
					if seenOld && fingerprint == watch.next {
						t.Log("Same native process activated exact B once the real vault lock was released")
						return
					}
					if fingerprint == want && time.Since(start) < 5*time.Second {
						if !seenOld {
							seenOld = true
							watch.release()
						}
						time.Sleep(50 * time.Millisecond)
						continue
					}
					t.Fatal("expected the same process to transition from trusted A to exact B; received", fingerprint)
				}
				if fingerprint != want {
					t.Fatal("native startup served an unexpected leaf")
				}
				t.Log("Fresh native management TLS via the exact application binary matched the expected recovered leaf")
				return
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("native process unreachable", e)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// The existing owned issuer and journal produced result before this probe.
// Each case has a distinct private copy of the actual old active material.
func checkAuthorizedRenewalPublicationBoundary(t *testing.T, origin, active, previous string, result acmeissuer.Result, oldLeaf *x509.Certificate, verify func(string)) {
	t.Helper()
	raw, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var public bytes.Buffer
	for _, der := range result.Chain {
		if err := pem.Encode(&public, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	window := observedCertificateRenewalWindow(oldLeaf, start)
	if window == nil || window.Status != "due" || !start.Before(oldLeaf.NotAfter) {
		t.Fatal("owned live predecessor no longer due")
	}
	for _, tc := range []struct {
		name     string
		boundary time.Time
		approved bool
		want     string
	}{
		{"expired_predecessor", oldLeaf.NotAfter, true, "tls_deploy_renewal_window_changed"},
		{"clock_rolled_back_before_due", window.StartsAt.Add(-time.Nanosecond), true, "tls_deploy_renewal_window_changed"},
		{"operator_approval_lost", start, false, "tls_deploy_renewal_approval_changed"},
		{"still_due_and_approved", start, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(localPrivateDir(t), "bounded-tls.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			now := start
			pin := sha256.Sum256(raw)
			checked := 0
			err := stageRecoveredManagementCertificateWithClock(origin, path, previous, result, func(actual [32]byte) bool {
				checked++
				now = tc.boundary // after the replacement file was synced
				return tc.approved && actual == pin
			}, func() time.Time { return now })
			observed, readErr := os.ReadFile(path)
			defer clear(observed)
			if readErr != nil || checked != 1 {
				t.Fatal("did not reach exact guarded publication boundary")
			}
			if tc.want != "" {
				if err == nil || err.Error() != tc.want || sha256.Sum256(observed) != pin {
					t.Error("denied publication modified active bytes or reported success", err)
				}
				return
			}
			_, rawKey, next, err := managementTLSMaterial(observed, "owned.test")
			defer clear(rawKey)
			if err != nil || len(next) == 0 || certificateHash(next[0].Raw) != result.Fingerprint {
				t.Fatal("the exact verified successor was not published")
			}
		})
	}
	t.Run("ordinary_fresh_handoff_preserves_its_publication_contract", func(t *testing.T) {
		path := filepath.Join(localPrivateDir(t), "initial-handoff-tls.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		_, keyPEM, chain, err := managementTLSMaterial(raw, "owned.test")
		defer clear(keyPEM)
		if err != nil || len(chain) < 2 {
			t.Fatal("missing owned handoff trust anchor")
		}
		// The private staging path used by the fresh site handoff sends
		// full material and a callback, but no due-only approved leaf.
		newPEM := append(bytes.Clone(public.Bytes()), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[len(chain)-1].Raw})...)
		nextRaw, err := json.Marshal(map[string]string{"certificatePEM": string(newPEM), "privateKeyPEM": string(keyPEM)})
		defer clear(nextRaw)
		if err != nil {
			t.Fatal(err)
		}
		now := start
		checked := 0
		digest, err := stageManagementTLSWithClock(origin, path, "", previous, "", false, nextRaw, false, ordinaryTLSPublication, func(actual [32]byte) bool {
			checked++ // site replay floor would have been written here
			now = window.StartsAt.Add(-time.Nanosecond)
			return actual == sha256.Sum256(raw)
		}, func() time.Time { return now })
		observed, readErr := os.ReadFile(path)
		defer clear(observed)
		if checked != 1 || err != nil || readErr != nil || digest != result.Fingerprint || !bytes.Equal(observed, nextRaw) {
			t.Fatal("ordinary staging acquired the management-only due gate", err, readErr)
		}
	})

	verify(previous)
}
