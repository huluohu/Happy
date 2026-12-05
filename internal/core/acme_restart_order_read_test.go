//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/identity"
)

func TestNativeResumedACMEStatusUsesOriginalSignerOnOwnedWire(t *testing.T) {
	t.Run("read-once", func(t *testing.T) { testNativeResumedACMEStatus(t, false, "ready", nil, 0, false, "", false) })
	t.Run("late-revoke", func(t *testing.T) {
		testNativeResumedACMEStatus(t, true, "processing", []string{"121"}, 0, false, "", true)
	})
	t.Run("processing", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "processing", []string{"121"}, 121, false, "", false)
	})
	t.Run("ambiguous", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "processing", []string{"61", "121"}, 0, false, "", false)
	})
	t.Run("not-processing", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "ready", []string{"121"}, 0, false, "", false)
	})
	t.Run("valid-after-finalize-intent", func(t *testing.T) { testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/cert/2", false) })
	t.Run("valid-without-finalize-intent", func(t *testing.T) { testNativeResumedACMEStatus(t, false, "valid", nil, 0, false, "/cert/2", true) })
	t.Run("valid-missing-certificate-role", func(t *testing.T) { testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "", true) })
	t.Run("valid-overlapping-certificate-role", func(t *testing.T) { testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/order/2", true) })
}

func TestNativeResumedACMECertificateCandidate(t *testing.T) {
	t.Run("read-once", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/cert/2", false, "verified")
	})
	t.Run("wrong-certificate-url", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/cert/3", true, "mismatch")
	})
	t.Run("withdrawn-after-order", func(t *testing.T) {
		testNativeResumedACMEStatus(t, true, "valid", nil, 0, true, "/cert/2", true, "revoked")
	})
	t.Run("no-finalize-intent", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "valid", nil, 0, false, "/cert/2", true, "unfinalized")
	})
	t.Run("wrong-candidate-key", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/cert/2", true, "wrong-key")
	})
	t.Run("no-later-expiry", func(t *testing.T) {
		testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/cert/2", true, "old-chain")
	})
}

// The final hop uses an actual local TLS listener and a separate owned ACME
// CA. Run the command in a subprocess when an exact product binary is supplied.
func TestNativeResumedACMEStageManagement(t *testing.T) {
	for _, mode := range []string{"stage", "stage-rootless", "stage-revoke", "stage-not-due", "stage-wrong-key", "stage-wrong-live"} {
		t.Run(mode, func(t *testing.T) {
			testNativeResumedACMEStatus(t, false, "valid", nil, 0, true, "/cert/2", mode != "stage" && mode != "stage-rootless", mode)
		})
	}
}

func testNativeResumedACMEStatus(t *testing.T, revoke bool, status string, retryAfter []string, expectedRetry uint32, finalized bool, certPath string, denied bool, mode ...string) {
	t.Helper()
	ctx := t.Context()
	pubFixtureAge := -time.Minute
	if len(mode) > 0 && strings.HasPrefix(mode[0], "stage") && mode[0] != "stage-not-due" {
		pubFixtureAge = -3 * time.Hour
	}
	f := nativeIssueFixtureAtAge(t, pubFixtureAge)
	pub := f.accountPublic.(*ecdsa.PublicKey)
	var reads, posts, certPosts atomic.Int32
	certMode := ""
	if len(mode) > 0 {
		certMode = mode[0]
	}
	old, err := x509.ParseCertificate(f.result.Chain[0])
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(f.result.Chain[1])
	if err != nil {
		t.Fatal(err)
	}
	replacement := *old
	replacement.SerialNumber = big.NewInt(31)
	replacement.NotAfter = old.NotAfter.Add(time.Hour)
	if certMode == "old-chain" {
		replacement.NotAfter = old.NotAfter
	}
	nextSPKI := f.result.LeafSPKI
	nextKey := old.PublicKey
	stage := strings.HasPrefix(certMode, "stage")
	if certMode != "" && (!stage || certMode == "stage-wrong-key") {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		spki, e := x509.MarshalPKIXPublicKey(key.Public())
		if e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(spki)
		nextSPKI = hex.EncodeToString(sum[:])
		if certMode != "wrong-key" {
			nextKey = key.Public()
		}
	}
	nextDER, err := x509.CreateCertificate(rand.Reader, &replacement, root, nextKey, f.caKey)
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nextDER})
	if certMode != "stage-rootless" {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	}
	var stagePolicy *NativeACMEResumedManagementStage
	var activeBefore []byte
	var live *ManagementTLS
	var startNative func(string) func()
	var stopNative func()
	if stage {
		private := t.TempDir()
		if err := os.Chmod(private, 0700); err != nil {
			t.Fatal(err)
		}
		active := filepath.Join(private, "management.json")
		seed, err := f.v.decrypt()
		if err != nil {
			t.Fatal(err)
		}
		var key []byte
		for _, item := range seed.Items {
			if item.Ref.ID == f.o.LeafRef {
				key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: item.PKCS8})
			}
		}
		clearACMEPayload(&seed)
		if len(key) == 0 {
			t.Fatal("fixture leaf key missing")
		}
		oldChain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: old.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
		activeBefore, err = json.Marshal(map[string]string{"certificatePEM": string(oldChain), "privateKeyPEM": string(key)})
		clear(key)
		defer clear(activeBefore)
		if err != nil || os.WriteFile(active, activeBefore, 0600) != nil {
			t.Fatal("cannot write TLS fixture", err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		origin := "https://owned.test:" + port
		if binary := os.Getenv("HAPPY_RESUMED_CERTIFICATE_BINARY"); certMode == "stage" && binary != "" {
			address := srv.Listener.Addr().String()
			if err := srv.Listener.Close(); err != nil {
				t.Fatal(err)
			}
			startNative = nativeACMEStagingProcess(t, binary, private, active, origin, address)
			stopNative = startNative(f.result.Fingerprint)
			defer func() { stopNative() }()
		} else {
			live, err = LoadReloadableManagementTLS(active, origin)
			if err != nil {
				t.Fatal(err)
			}
			defer live.Close()
			srv.TLS = live.TLSConfig()
			if certMode == "stage-wrong-live" {
				srv.TLS = &tls.Config{}
			}
			srv.StartTLS()
			defer srv.Close()
		}
		stagePolicy = &NativeACMEResumedManagementStage{Origin: origin, Input: active}
	}
	var revokedPath atomic.Pointer[string]
	reply := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuerURL := "https://" + r.Host
		n := reads.Add(1)
		w.Header().Set("Replay-Nonce", fmt.Sprintf("native-read-%d", n))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/directory":
			reply(w, map[string]string{"newNonce": issuerURL + "/nonce", "newAccount": issuerURL + "/new-account", "newOrder": issuerURL + "/new-order"})
		case r.Method == "HEAD" && r.URL.Path == "/nonce":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == "POST" && (r.URL.Path == "/order/2" || certMode != "" && r.URL.Path == "/cert/2"):
			isCert := r.URL.Path == "/cert/2"
			if isCert {
				certPosts.Add(1)
				if certMode == "stage-revoke" {
					if path := revokedPath.Load(); path != nil && os.Remove(*path) != nil {
						t.Error("unable to withdraw stage approval")
					}
				}
			} else {
				posts.Add(1)
			}
			var req struct{ Protected, Payload, Signature string }
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req) != nil {
				t.Error("owned CA did not receive a readable JWS")
				w.WriteHeader(400)
				return
			}
			head, er := base64.RawURLEncoding.Strict().DecodeString(req.Protected)
			sig, es := base64.RawURLEncoding.Strict().DecodeString(req.Signature)
			sum := sha256.Sum256([]byte(req.Protected + "." + req.Payload))
			var p struct{ Alg, Kid, URL, Nonce string }
			if er != nil || es != nil || len(sig) != 64 || json.Unmarshal(head, &p) != nil ||
				p.Alg != "ES256" || p.Kid != issuerURL+"/account/1" || p.URL != issuerURL+r.URL.Path ||
				!strings.HasPrefix(p.Nonce, "native-read-") || req.Payload != "" ||
				!ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
				t.Error("status request did not use the same native issuer account and exact empty payload")
				w.WriteHeader(400)
				return
			}
			if isCert {
				w.Header().Set("Content-Type", "application/pem-certificate-chain")
				_, _ = w.Write(chainPEM)
				return
			}
			if path := revokedPath.Load(); path != nil && certMode != "stage-revoke" {
				if err := os.Remove(*path); err != nil {
					t.Error("owned approval could not be withdrawn")
					w.WriteHeader(500)
					return
				}
			}
			w.Header().Set("Location", issuerURL+"/order/2")
			for _, value := range retryAfter {
				w.Header().Add("Retry-After", value)
			}
			result := map[string]any{"status": status, "identifiers": []map[string]string{{"type": "dns", "value": "owned.test"}},
				"authorizations": []string{issuerURL + "/auth/2"}, "finalize": issuerURL + "/finalize/2"}
			if certPath != "" {
				result["certificate"] = issuerURL + certPath
			}
			reply(w, result)
		default:
			t.Errorf("unexpected method/role: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	issuerURL := s.URL
	f.o.Intent.TermsURL = ""
	f.o.Intent.DirectoryURL, f.o.Intent.Address, f.o.NonceURL = issuerURL+"/directory", s.Listener.Addr().String(), issuerURL+"/nonce"
	f.o.TransportCertificates = [][]byte{s.Certificate().Raw}
	f.o.TransportTrust = acmeManagementHash(f.o.TransportCertificates)
	f.result.OriginSHA256 = acmeManagementHash(f.o)
	prior, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	if e = prior.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	issueLedgerAdvance(t, prior, f.o)
	done := issueJournalRecord(f.o, "issued")
	done.OrderURL, done.Fingerprint = issuerURL+"/order/1", f.result.Fingerprint
	if e = prior.Journal().Save(ctx, done); e != nil {
		t.Fatal(e)
	}
	if e = prior.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}
	oldHistory, e := prior.HistoryStore().Load(ctx, f.o.Intent.ID)
	if e != nil {
		t.Fatal(e)
	}
	a := acmeissuer.RenewalResumeApproval{
		PreviousID: f.o.Intent.ID, PreviousFingerprint: f.result.Fingerprint, HistorySHA256: acmeVaultHash(oldHistory),
		ID: NewID(), NextLeafSPKI: nextSPKI, Binding: acmeissuer.Binding{Owner: f.b.Owner, Session: "reopen-status-session", Revision: 2},
	}
	store := func(name string) (*ACMEVault, *ACMEVaultRecoveryStore, string, string) {
		t.Helper()
		p, m, _ := acmeVaultFixture(t)
		v, e := CreateACMEVault(p, m, f.b)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(v.Close)
		recovery, e := v.EnableRecoveryStore(f.b, name)
		if e != nil {
			t.Fatal(e)
		}
		return v, recovery, p, m
	}
	nextVault, next, nextPath, nextMaster := store("owned-renewal-state")
	j, e := openRestartACMERenewalJournal(ctx, prior, next, a)
	if e != nil {
		t.Fatal(e)
	}
	row := acmeissuer.Record{ID: a.ID, Binding: a.Binding, IntentSHA256: j.seal.IntentSHA256, Phase: "intent"}
	if e = j.Save(ctx, row); e != nil {
		t.Fatal(e)
	}
	role := acmeissuer.ResumedOrderBinding{AccountURL: issuerURL + "/account/1", FinalizeURL: issuerURL + "/finalize/2", AuthorizationURL: issuerURL + "/auth/2"}
	roleRaw, _ := json.Marshal(role)
	row.Phase, row.OrderURL, row.OrderBinding = "order-observed", issuerURL+"/order/2", string(roleRaw)
	if e = j.Save(ctx, row); e != nil {
		t.Fatal(e)
	}
	if finalized {
		bad := row
		bad.Phase, bad.OrderBinding, bad.OrderURL = "finalize-intent", "", issuerURL+"/order/3"
		if e = j.Save(ctx, bad); e == nil {
			t.Fatal("a different order could claim finalize intent")
		}
		row.Phase, row.OrderBinding = "finalize-intent", ""
		if e = j.Save(ctx, row); e != nil {
			t.Fatal(e)
		}
		if e = j.Save(ctx, row); e == nil {
			t.Fatal("finalize intent was repeated")
		}
	}
	row.Phase, row.OrderBinding = "unknown", ""
	if e = j.Save(ctx, row); e != nil {
		t.Fatal(e)
	}
	before, e := j.Load(ctx)
	if e != nil {
		t.Fatal(e)
	}
	approval := acmeissuer.ResumedOrderReadApproval{ID: "owned-status-only", Renewal: a, JournalSHA256: acmeManagementHash(before)}
	nextVault.Close()
	f.v.Close()
	dir := t.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policyPath := filepath.Join(dir, "order-status.json")
	policy := NativeACMEResumedStatusPolicy{
		Version: 1, Host: "owned.test", Binding: f.b, Approval: approval, ExpiresAt: time.Now().UTC().Add(time.Hour),
		Predecessor: NativeACMERenewalStoreRef{Vault: f.path, Master: f.master, Installation: f.o.Owner.Installation},
		Renewal:     NativeACMERenewalStoreRef{Vault: nextPath, Master: nextMaster, Installation: "owned-renewal-state"},
	}
	write := func() {
		t.Helper()
		var input any = policy
		if certMode != "" {
			input = NativeACMEResumedCertificatePolicy{NativeACMEResumedStatusPolicy: policy, CertificateURL: issuerURL + "/cert/2", ManagementStage: stagePolicy}
		}
		body, e := json.Marshal(input)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(policyPath, body, 0600); e != nil {
			t.Fatal(e)
		}
	}
	// A copied policy cannot turn its expired approval into any network effect.
	policy.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	write()
	if certMode == "" {
		_, e = InspectNativeACMEResumedOrderStatus(ctx, policyPath)
	} else {
		_, e = FetchNativeACMEResumedCertificate(ctx, policyPath)
	}
	if e == nil || reads.Load() != 0 {
		t.Fatal("an expired status approval permitted issuer traffic", e)
	}
	policy.ExpiresAt = time.Now().UTC().Add(time.Hour)
	write()
	if certMode == "verified" {
		statusPath := filepath.Join(dir, "status-only.json")
		body, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(statusPath, body, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := FetchNativeACMEResumedCertificate(ctx, statusPath); err == nil || reads.Load() != 0 {
			t.Fatal("status policy could grant certificate traffic", err)
		}
		if _, err := InspectNativeACMEResumedOrderStatus(ctx, policyPath); err == nil || reads.Load() != 0 {
			t.Fatal("certificate policy substituted for status policy", err)
		}
		out, err := InspectNativeACMEResumedOrderStatus(ctx, statusPath)
		if err != nil || out.Status != "valid" || posts.Load() != 1 || certPosts.Load() != 0 {
			t.Fatal("independent status operation failed or fetched a certificate", err, out)
		}
		posts.Store(0)
	}
	if revoke || certMode == "stage-revoke" {
		revokedPath.Store(&policyPath)
	}
	var out acmeissuer.RecoveryObservation
	if stage {
		if _, err := FetchNativeACMEResumedCertificate(ctx, policyPath); err == nil || reads.Load() != 0 {
			t.Fatal("stage policy reused as read-only")
		}
		if _, err := StageNativeACMEResumedManagementCertificate(ctx, filepath.Join(dir, "absent")); err == nil || reads.Load() != 0 {
			t.Fatal("unapproved stage made network effects")
		}
		var digest string
		if binary := os.Getenv("HAPPY_RESUMED_CERTIFICATE_BINARY"); binary != "" {
			raw, err := exec.CommandContext(ctx, binary, "acme-resumed-certificate", "--policy", policyPath, "--stage-management").Output()
			e = err
			if !denied {
				if !strings.HasPrefix(string(raw), "staged-not-confirmed ") {
					t.Fatalf("unexpected stage output %q: %v", raw, err)
				}
				digest = strings.TrimSpace(strings.TrimPrefix(string(raw), "staged-not-confirmed "))
			} else if len(raw) != 0 {
				t.Fatal("denied stage disclosed output")
			}
		} else {
			digest, e = StageNativeACMEResumedManagementCertificate(ctx, policyPath)
		}
		want := int32(1)
		if certMode == "stage-not-due" || certMode == "stage-wrong-key" || certMode == "stage-wrong-live" {
			want = 0
		}
		if (e != nil) != denied || posts.Load() != want || certPosts.Load() != want {
			t.Fatalf("stage effects: %v order=%d cert=%d", e, posts.Load(), certPosts.Load())
		}
		activeAfter, err := os.ReadFile(stagePolicy.Input)
		defer clear(activeAfter)
		if err != nil {
			t.Fatal(err)
		}
		if denied {
			if !bytes.Equal(activeBefore, activeAfter) || digest != "" {
				t.Fatal("denied stage changed the active input")
			}
		} else {
			if digest != certificateHash(nextDER) || bytes.Equal(activeBefore, activeAfter) {
				t.Fatal("incorrect staged leaf")
			}
			if startNative != nil {
				waitForNativeACMEStageLeaf(t, stagePolicy.Origin, stagePolicy.Input, digest, 13*time.Second)
				stopNative()
				stopNative = startNative(digest)
				t.Log("exact Happy recovered the finalized order once, switched the live trusted HTTPS leaf without restart, and kept it after process restart")
			} else {
				if err := ConfirmLoopbackManagementTLS(ctx, stagePolicy.Origin, stagePolicy.Input, digest); err == nil {
					t.Fatal("staging alone cannot be reported as live")
				}
				if changed, err := live.Reload(); err != nil || !changed {
					t.Fatal("listener could not reload the staged certificate", err)
				}
				if err := ConfirmLoopbackManagementTLS(ctx, stagePolicy.Origin, stagePolicy.Input, digest); err != nil {
					t.Fatal("new leaf not in a trusted live TLS handshake", err)
				}
				restarted, err := LoadReloadableManagementTLS(stagePolicy.Input, stagePolicy.Origin)
				if err != nil {
					t.Fatal("cannot cold-load the staged result", err)
				}
				defer restarted.Close()
				if hex.EncodeToString(restarted.leaf[:]) != digest {
					t.Fatal("cold load reverted certificate")
				}
			}

		}
	} else if certMode != "" {
		wantOrder, wantCert := int32(1), int32(0)
		if certMode == "unfinalized" {
			wantOrder = 0
		}
		if certMode == "verified" || certMode == "old-chain" || certMode == "wrong-key" {
			wantCert = 1
		}
		if binary := os.Getenv("HAPPY_RESUMED_CERTIFICATE_BINARY"); binary != "" {
			raw, er := exec.CommandContext(ctx, binary, "acme-resumed-certificate", "--policy", policyPath).Output()
			e = er
			if denied && len(raw) != 0 || !denied && !bytes.Equal(raw, chainPEM) {
				t.Fatalf("unexpected candidate PEM: %d bytes", len(raw))
			}
		} else {
			var candidate acmeissuer.Result
			candidate, e = FetchNativeACMEResumedCertificate(ctx, policyPath)
			if denied && len(candidate.Chain) != 0 || !denied && (len(candidate.Chain) != 2 || !bytes.Equal(candidate.Chain[0], nextDER) || candidate.Fingerprint != certificateHash(nextDER)) {
				t.Fatalf("candidate boundary mismatch: %v, %d certs", e, len(candidate.Chain))
			}
		}
		if (e != nil) != denied || posts.Load() != wantOrder || certPosts.Load() != wantCert {
			t.Fatalf("candidate effects: %v order=%d cert=%d", e, posts.Load(), certPosts.Load())
		}
	} else if binary := os.Getenv("HAPPY_RESUMED_ORDER_STATUS_BINARY"); binary != "" {
		cmd := exec.CommandContext(ctx, binary, "acme-resumed-order-status", "--policy", policyPath)
		raw, er := cmd.Output()
		e = er
		if denied {
			if len(raw) != 0 {
				t.Fatal("denied installed request printed a result")
			}
		} else if er != nil || json.Unmarshal(raw, &out) != nil || bytes.Contains(raw, []byte(issuerURL)) ||
			bytes.Contains(raw, []byte(`"retryAfterSeconds":`)) != (expectedRetry != 0) {
			t.Fatal("installed order status output invalid", er)
		}
	} else {
		out, e = InspectNativeACMEResumedOrderStatus(ctx, policyPath)
	}
	if certMode == "" && denied {
		if e == nil || out != (acmeissuer.RecoveryObservation{}) || posts.Load() != 1 {
			t.Fatal("denied query published a receipt or repeated", out, e, posts.Load())
		}
	} else if certMode == "" && (e != nil || out.Status != status || out.RetryAfterSeconds != expectedRetry || !out.OriginalUnknown || posts.Load() != 1) {
		t.Fatal("one query with original native account failed", out, e, posts.Load())
	}
	reopened, e := OpenACMEVault(nextPath, nextMaster, f.b)
	if e != nil {
		t.Fatal(e)
	}
	storeAfter, e := reopened.RecoveryStore(f.b, "owned-renewal-state")
	if e != nil {
		reopened.Close()
		t.Fatal(e)
	}
	branch, e := storeAfter.Load(ctx, j.branch)
	reopened.Close()
	var unchanged restartRenewalEnvelope
	if e != nil || !acmeRecoveryCanonical(branch, &unchanged) || acmeManagementHash(unchanged.Records) != approval.JournalSHA256 {
		t.Fatal("status query altered original renewal journal", e)
	}
	rn := reads.Load()
	policy.Approval.ID = "cannot-repeat-sticky-audit"
	write()
	if certMode == "" {
		_, e = InspectNativeACMEResumedOrderStatus(ctx, policyPath)
	} else if certMode == "verified" || certMode == "old-chain" || certMode == "wrong-key" {
		_, e = FetchNativeACMEResumedCertificate(ctx, policyPath)
	} else {
		return
	}
	if e == nil || reads.Load() != rn {
		t.Fatal("retry escaped scope audit", e)
	}
}

func waitForNativeACMEStageLeaf(t *testing.T, origin, active, fingerprint string, within time.Duration) {
	t.Helper()
	until := time.Now().Add(within)
	for {
		ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
		err := ConfirmLoopbackManagementTLS(ctx, origin, active, fingerprint)
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("exact native leaf not observed: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func nativeACMEStagingProcess(t *testing.T, binary, folder, active, origin, bind string) func(string) func() {
	t.Helper()
	state := filepath.Join(folder, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned renewal fixture","license":"CC0 synthetic","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := OpenLocalIdentity(filepath.Join(state, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := owner.Preview(LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Owned renewal fixture"}, "a synthetic fixture-only renewal enrollment phrase")
	if err == nil {
		_, err = owner.Execute(plan.ID, true)
	}
	owner.Close()
	if err != nil {
		t.Fatal(err)
	}
	return func(leaf string) func() {
		process := exec.CommandContext(t.Context(), binary, "--data="+state, "--listen="+bind, "--management-origin="+origin, "--management-tls-input="+active, "--management-tls-reload")
		if err := process.Start(); err != nil {
			t.Fatal(err)
		}
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			_ = process.Process.Signal(os.Interrupt)
			done := make(chan error, 1)
			go func() { done <- process.Wait() }()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("native TLS process did not exit cleanly: %v", err)
				}
			case <-time.After(3 * time.Second):
				_ = process.Process.Kill()
				<-done
				t.Error("native TLS process did not stop")
			}
		}
		t.Cleanup(stop)
		waitForNativeACMEStageLeaf(t, origin, active, leaf, 5*time.Second)
		return stop
	}
}
