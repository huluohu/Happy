//go:build happy_owned_tls_test

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIndependentOwnedTLSCloudflareAuthorityAndReceipt(t *testing.T) {
	for _, mode := range []string{"verified", "lost-response"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if e := os.Chmod(dir, 0700); e != nil {
				t.Fatal(e)
			}
			statePath := filepath.Join(dir, "state.json")
			policy, e := identity.ParsePasswordPolicy([]byte(syntheticServerPolicy))
			if e != nil {
				t.Fatal(e)
			}
			local, e := core.OpenLocalIdentity(statePath, policy)
			if e != nil {
				t.Fatal(e)
			}
			plan, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "tls-owner", DisplayName: "TLS fixture"}, "synthetic independent TLS owner passphrase")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = local.Execute(plan.ID, true); e != nil {
				t.Fatal(e)
			}
			local.Close()
			g, e := core.OpenWithOptions(statePath, core.OpenOptions{PasswordPolicy: policy})
			if e != nil {
				t.Fatal(e)
			}
			defer g.Close()
			listener, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			s := New(g, "synthetic-unused-bootstrap", listener.Addr().String(), nil)
			hs := &http.Server{Handler: s, ReadHeaderTimeout: time.Second}
			serveDone := make(chan struct{})
			go func() { defer close(serveDone); _ = hs.Serve(listener) }()
			defer func() {
				_ = hs.Close()
				select {
				case <-serveDone:
				case <-time.After(time.Second):
					t.Error("HTTP join timeout")
				}
			}()
			jar, _ := cookiejar.New(nil)
			w := &cfWire{t: t, client: &http.Client{Jar: jar, Timeout: 3 * time.Second}, origin: "http://" + listener.Addr().String(), captures: map[string]json.RawMessage{}}
			defer w.client.CloseIdleConnections()
			w.login()
			w.captures["defaultDescriptor"] = w.call("GET", "/api/ddns/cloudflare/descriptor", nil, 200)
			var count atomic.Int32
			var patches atomic.Int32
			arrived := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unlock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unlock()
			var currentMu sync.Mutex
			before, after, kind := "192.0.2.1", "192.0.2.2", "A"
			if mode == "verified-aaaa" {
				before, after, kind = "2001:db8::1", "2001:db8::2", "AAAA"
			}
			current := before
			zone := strings.Repeat("a", 32)
			record := strings.Repeat("b", 32)
			token := "synthetic-TLS-only-credential"
			handler := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				count.Add(1)
				if r.Host != "api.cloudflare.com" || r.TLS.ServerName != "api.cloudflare.com" || r.URL.Path != "/client/v4/zones/"+zone+"/dns_records/"+record || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("official protocol binding lost")
					rw.WriteHeader(400)
					return
				}
				if r.Method == "PATCH" {
					if patches.Add(1) != 1 {
						t.Error("duplicate PATCH")
					}
					body, e := io.ReadAll(io.LimitReader(r.Body, 1024))
					if e != nil {
						t.Error("PATCH body failed")
						return
					}
					var p map[string]string
					if json.Unmarshal(body, &p) != nil || len(p) != 1 || p["content"] != after {
						t.Error("non-content PATCH")
						return
					}
					raw, e := os.ReadFile(statePath)
					if e != nil {
						t.Error(e)
						return
					}
					var disk struct {
						Jobs []core.Job `json:"jobs"`
					}
					if json.Unmarshal(raw, &disk) != nil {
						t.Error("disk decode")
						return
					}
					durable := false
					for _, j := range disk.Jobs {
						if j.Operation == "ddns.cloudflare_update" && j.Status == "running" {
							durable = true
						}
					}
					if !durable {
						t.Error("PATCH before durable running")
					}
					currentMu.Lock()
					current = after
					currentMu.Unlock()
					close(arrived)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					case <-time.After(1500 * time.Millisecond):
						t.Error("fixture release deadline")
						return
					}
					if mode == "lost-response" {
						conn, _, e := rw.(http.Hijacker).Hijack()
						if e == nil {
							_ = conn.Close()
						}
						return
					}
				} else if r.Method != "GET" {
					t.Error("unexpected provider method")
					return
				}
				currentMu.Lock()
				value := current
				currentMu.Unlock()
				_ = json.NewEncoder(rw).Encode(map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": map[string]any{"id": record, "name": "home.example", "type": kind, "content": value, "proxied": false, "ttl": 300}})
			})
			key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			template := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{"api.cloudflare.com"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if e != nil {
				t.Fatal(e)
			}
			provider := httptest.NewUnstartedServer(handler)
			provider.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
			provider.Config.ReadTimeout = 2 * time.Second
			provider.StartTLS()
			defer provider.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			input := filepath.Join(dir, "credential.json")
			credentialsRaw, _ := json.Marshal(map[string]any{"version": "cloudflare-token-v1", "credentials": []any{map[string]string{"ref": "home", "zoneId": zone, "token": token}}})
			if e = os.WriteFile(input, credentialsRaw, 0600); e != nil {
				t.Fatal(e)
			}
			custody, e := core.LoadOwnedCloudflareDNSCredentialsForTest(input, provider.Listener.Addr().String(), ca)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { g.Close(); custody.Close() }()
			if e = g.ConfigureCloudflareDNS(custody); e != nil {
				t.Fatal(e)
			}
			w.captures["descriptor"] = w.call("GET", "/api/ddns/cloudflare/descriptor", nil, 200)
			spec := map[string]any{"kind": "ddns", "name": "home", "enabled": true, "listen": "", "target": "", "cloudflareDNS": map[string]string{"provider": "cloudflare-v1", "credentialRef": "home", "zoneId": zone, "recordId": record, "recordName": "home.example", "recordType": kind, "content": after}}
			configRaw := w.call("POST", "/api/preview", spec, 200)
			var cp core.Plan
			if e = json.Unmarshal(configRaw, &cp); e != nil {
				t.Fatal(e)
			}
			w.call("POST", "/api/execute", map[string]any{"planId": cp.ID, "key": "config-key", "confirm": true}, 200)
			if count.Load() != 0 {
				t.Fatal("implicit provider I/O")
			}
			w.call("POST", "/api/ddns/cloudflare/preview", map[string]any{"name": "home", "readConsent": false}, 400)
			if count.Load() != 0 {
				t.Fatal("unconsented read")
			}
			raw := w.call("POST", "/api/ddns/cloudflare/preview", map[string]any{"name": "home", "readConsent": true}, 200)
			w.captures["review"] = raw
			var review core.CloudflareDNSReview
			if e = json.Unmarshal(raw, &review); e != nil {
				t.Fatal(e)
			}
			if patches.Load() != 0 || count.Load() != 1 {
				t.Fatal("preview did not perform exactly one GET")
			}
			tuple := map[string]any{"planId": review.ID, "key": "provider-key"}
			execute := map[string]any{"planId": review.ID, "key": "provider-key", "confirm": review.ID}
			// Independent denial controls run through actual TCP HTTP and tagged TLS provider.
			w.call("POST", "/api/ddns/cloudflare/execute", map[string]any{"planId": review.ID, "key": "bad-confirm", "confirm": "yes"}, 400)
			otherJar, _ := cookiejar.New(nil)
			otherClient := &http.Client{Jar: otherJar, Timeout: 3 * time.Second}
			defer otherClient.CloseIdleConnections()
			other := &cfWire{t: t, client: otherClient, origin: w.origin}
			other.login()
			other.call("POST", "/api/ddns/cloudflare/execute", execute, 409)
			if count.Load() != 1 || patches.Load() != 0 {
				t.Fatal("denied admission issued provider IO")
			}
			w.captures["execute202"] = w.call("POST", "/api/ddns/cloudflare/execute", execute, 202)
			var admitted struct {
				Job core.Job `json:"job"`
			}
			if json.Unmarshal(w.captures["execute202"], &admitted) != nil || admitted.Job.ID == "" || admitted.Job.PlanID != review.ID || admitted.Job.Version != review.Version || admitted.Job.Digest != review.Digest || admitted.Job.Status != "running" {
				t.Fatal("202 receipt not bound to reviewed tuple")
			}
			w.call("POST", "/api/ddns/cloudflare/execute", map[string]any{"planId": review.ID, "key": "different-consumed-key", "confirm": review.ID}, 400)

			// This statement is reached only after the real HTTP client consumed 202.
			select {
			case <-arrived:
			case <-time.After(time.Second):
				t.Fatal("PATCH never arrived")
			}
			if mode == "revoke" {
				w.call("POST", "/api/logout", map[string]any{}, 200)
				w.login()
			}
			unlock()
			deadline := time.Now().Add(1500 * time.Millisecond)
			var job core.Job
			for {
				raw = w.call("POST", "/api/ddns/cloudflare/receipt", tuple, 200)
				var env struct {
					Job core.Job `json:"job"`
				}
				if e = json.Unmarshal(raw, &env); e != nil {
					t.Fatal(e)
				}
				job = env.Job
				if job.Status != "running" {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("terminal receipt deadline")
				}
				time.Sleep(5 * time.Millisecond)
			}
			w.captures["receipt"] = raw
			if job.ID != admitted.Job.ID || job.PlanID != admitted.Job.PlanID || job.Version != admitted.Job.Version || job.Digest != admitted.Job.Digest {
				t.Fatal("terminal receipt changed original tuple")
			}

			want := "succeeded"
			if mode == "lost-response" || mode == "revoke" {
				want = "unknown"
			}
			if job.Status != want {
				t.Fatalf("status %s want %s", job.Status, want)
			}
			w.call("POST", "/api/ddns/cloudflare/execute", execute, 202)
			if patches.Load() != 1 {
				t.Fatal("tuple replay resent PATCH")
			}
			if mode == "lost-response" || mode == "revoke" {
				raw = w.call("POST", "/api/ddns/cloudflare/read-current", map[string]any{"jobId": job.ID, "readConsent": true}, 200)
				w.captures["readCurrent"] = raw
				var read core.CloudflareDNSReadCurrent
				if json.Unmarshal(raw, &read) != nil || !read.MatchesTarget || read.HistoricalOutcome != "unknown" || read.OperationStatus != "unknown" {
					t.Fatal("readback laundered history")
				}
				w.captures["receiptAfterRead"] = w.call("POST", "/api/ddns/cloudflare/receipt", tuple, 200)
				var again struct {
					Job core.Job `json:"job"`
				}
				if json.Unmarshal(w.captures["receiptAfterRead"], &again) != nil || again.Job.Status != "unknown" {
					t.Fatal("readback mutated durable outcome")
				}
			}
			if mode == "lost-response" {
				before := count.Load()
				w.call("POST", "/api/ddns/cloudflare/preview", map[string]any{"name": "home", "readConsent": true}, 409)
				if count.Load() != before || patches.Load() != 1 {
					t.Fatal("unknown fence allowed additional IO")
				}
				_ = hs.Close()
				g.Close()
				reopened, err := core.OpenWithOptions(statePath, core.OpenOptions{PasswordPolicy: policy})
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				if err := reopened.ConfigureCloudflareDNS(custody); err != nil {
					t.Fatal(err)
				}
				fresh := httptest.NewUnstartedServer(nil)
				fresh.Config.Handler = New(reopened, "synthetic-unused-bootstrap", fresh.Listener.Addr().String(), nil)
				fresh.Start()
				defer fresh.Close()
				freshJar, _ := cookiejar.New(nil)
				browser := cfWire{t: t, client: &http.Client{Jar: freshJar, Timeout: 3 * time.Second}, origin: fresh.URL}
				defer browser.client.CloseIdleConnections()
				browser.login()
				raw := browser.call("GET", "/api/ddns/cloudflare/descriptor", nil, 200)
				var descriptor struct {
					RecentUnresolved []struct {
						ID, Service, RecordName, RecordType, After string
					} `json:"recentUnresolved"`
				}
				if json.Unmarshal(raw, &descriptor) != nil || len(descriptor.RecentUnresolved) != 1 {
					t.Fatal("original unknown is not discoverable after both sessions restart")
				}
				row := descriptor.RecentUnresolved[0]
				if row.ID != job.ID || row.Service != "home" || row.RecordName != "home.example" || row.RecordType != kind || row.After != after ||
					strings.Contains(string(raw), token) || strings.Contains(string(raw), job.PlanID) || strings.Contains(string(raw), "provider-key") || count.Load() != before {
					t.Fatal("discovery changed evidence, exposed replay material, or contacted provider")
				}
				raw = browser.call("POST", "/api/ddns/cloudflare/read-current", map[string]any{"jobId": row.ID, "readConsent": true}, 200)
				var current core.CloudflareDNSReadCurrent
				if json.Unmarshal(raw, &current) != nil || !current.MatchesTarget || current.HistoricalOutcome != "unknown" || current.JobID != job.ID {
					t.Fatal("cold observation laundered history")
				}
				browser.call("POST", "/api/ddns/cloudflare/preview", map[string]any{"name": "home", "readConsent": true}, 409)
				if count.Load() != before+1 || patches.Load() != 1 {
					t.Fatal("cold observation replayed write")
				}
				admin, err := reopened.AuthenticateIdentity("tls-owner", "synthetic independent TLS owner passphrase", "new owner setup")
				if err != nil {
					t.Fatal(err)
				}
				second, err := reopened.PreviewAccountCredential(admin, core.AccountDraft{Operation: "create", Username: "other-owner", DisplayName: "Other owner", Role: "owner", ServiceNames: []string{}}, "synthetic independent TLS owner passphrase", "a second independent test-only secret")
				if err != nil {
					t.Fatal(err)
				}
				if receipt, err := reopened.ExecuteAccountChange(admin, second.ID, "different-owner-setup"); err != nil || receipt.Status != "succeeded" {
					t.Fatal("second owner setup", err)
				}
				otherJar, _ := cookiejar.New(nil)
				another := cfWire{t: t, client: &http.Client{Jar: otherJar, Timeout: 3 * time.Second}, origin: fresh.URL}
				defer another.client.CloseIdleConnections()
				another.call("GET", "/api/auth/mode", nil, 200)
				another.call("POST", "/api/login", map[string]any{"username": "other-owner", "password": "a second independent test-only secret"}, 200)
				raw = another.call("GET", "/api/ddns/cloudflare/descriptor", nil, 200)
				if strings.Contains(string(raw), row.ID) {
					t.Fatal("different owner saw the original unresolved attempt")
				}
				another.call("POST", "/api/ddns/cloudflare/read-current", map[string]any{"jobId": row.ID, "readConsent": true}, 400)
				if count.Load() != before+1 || patches.Load() != 1 {
					t.Fatal("different owner crossed provider boundary")
				}
				spec["enabled"] = false
				raw = browser.call("POST", "/api/preview", spec, 200)
				var disable core.Plan
				if json.Unmarshal(raw, &disable) != nil || disable.ID == "" {
					t.Fatal("cannot review disabling saved policy")
				}
				browser.call("POST", "/api/execute", map[string]any{"planId": disable.ID, "key": "disable-policy", "confirm": true}, 200)
				raw = browser.call("GET", "/api/ddns/cloudflare/descriptor", nil, 200)
				if strings.Contains(string(raw), row.ID) {
					t.Fatal("disabled policy exposed unresolved participant")
				}
				browser.call("POST", "/api/ddns/cloudflare/read-current", map[string]any{"jobId": row.ID, "readConsent": true}, 400)
				if count.Load() != before+1 || patches.Load() != 1 {
					t.Fatal("stale policy read crossed provider boundary")
				}
			}
			if dest := os.Getenv("HAPPY_CF_TLS_PUBLIC_CAPTURE"); dest != "" {
				b, _ := json.MarshalIndent(w.captures, "", "  ")
				if strings.Contains(string(b), token) {
					t.Fatal("secret in public capture")
				}
				if e = os.WriteFile(filepath.Join(dest, mode+".json"), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}
