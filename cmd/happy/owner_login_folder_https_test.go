//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
)

func TestOwnerLoginReadsExactOriginalFileOverOwnedHappyHTTPS(t *testing.T) {
	const owner, secret = "fixture-owner", "owned synthetic happy original fixture password"
	dir := filepath.Join(t.TempDir(), "app")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned fixture","license":"CC0","entries":["unrelated fixture"]}`))
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	local, err := core.OpenLocalIdentity(state, policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: owner, DisplayName: "Owner fixture"}, secret)
	if err == nil {
		_, err = local.Execute(plan.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "enroll")
	if err = os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	enroll := filepath.Join(private, "fixture.json")
	creds, _ := json.Marshal(map[string]string{"username": owner, "password": secret})
	if err = os.WriteFile(enroll, creds, 0600); err != nil {
		t.Fatal(err)
	}
	clear(creds)
	local, err = core.OpenLocalIdentity(state, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = local.EnrollOwnedFolders(t.Context(), enroll, func(p core.LocalFolderEnrollmentPlan) bool {
		return p.Operation == "files.folders.enroll" && p.MediaRoot == "" && p.MediaProfile == ""
	})
	local.Close()
	if removeErr := os.Remove(enroll); err != nil || removeErr != nil {
		t.Fatal("owned fixture enrollment", err, removeErr)
	}
	gateway, err := core.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	actor, err := gateway.AuthenticateIdentity(owner, secret, core.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gateway.IssueManagementSession(actor); err != nil {
		t.Fatal(err)
	}
	var item fb.Item
	err = gateway.WithEnrolledFolderMedia(t.Context(), actor, func(folder *fb.FolderMedia, access fb.Access) error {
		listing, err := folder.List(access, "root")
		if err != nil {
			return err
		}
		item, err = folder.Upload(access, fb.FolderUploadRequest{Parent: "root", Name: "owned.txt", ParentRevision: listing.Current.Revision,
			Version: listing.Version, Generation: listing.Generation}, []byte("this is the original owned file"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	gateway.RevokeAccountSession(actor)
	tlsPath, ca, _ := nativeManagementTLSFixture(t, dir)
	other := filepath.Join(t.TempDir(), "wrong")
	if err = os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	_, badCA, _ := nativeManagementTLSFixture(t, other)
	raw, err := os.ReadFile(tlsPath)
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct{ CertificatePEM, PrivateKeyPEM string }
	err = json.Unmarshal(raw, &bundle)
	clear(raw)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := tls.X509KeyPair([]byte(bundle.CertificatePEM), []byte(bundle.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	addr := ts.Listener.Addr().String()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://localhost:" + port
	handler, err := server.NewWithOrigin(gateway, "only fixture bootstrap unused", origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	var login, file, logout atomic.Int64
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login":
			login.Add(1)
		case "/api/files/folders/download":
			file.Add(1)
		case "/api/logout":
			logout.Add(1)
		}
		handler.ServeHTTP(w, r)
	})
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	ts.StartTLS()
	defer ts.Close()

	for _, tc := range []struct {
		name, user, password, id, digest, trust string
		ok, touchesFile, touchesLogin           bool
	}{
		{"approved", owner, secret, item.ID, item.SHA256, ca, true, true, true},
		{"wrong-password", owner, "wrong password fixture", item.ID, item.SHA256, ca, false, false, true},
		{"wrong-account", "unrelated-fixture-owner", secret, item.ID, item.SHA256, ca, false, false, true},
		{"wrong-file", owner, secret, "f-" + strings.Repeat("1", 32), item.SHA256, ca, false, true, true},
		{"wrong-ca", owner, secret, item.ID, item.SHA256, badCA, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, d, s := login.Load(), file.Load(), logout.Load()
			raw, err := json.Marshal(map[string]any{"username": tc.user, "password": tc.password,
				"folder": ownerFolderFile{FolderDownloadRequest: fb.FolderDownloadRequest{Parent: "root", FileID: tc.id,
					Revision: item.Revision, SHA256: tc.digest}, Bytes: &item.Bytes}})
			if err != nil {
				t.Fatal(err)
			}
			defer clear(raw)
			var out bytes.Buffer
			err = runOwnerLoginCheck([]string{"--listen", addr, "--management-origin", origin, "--management-ca", tc.trust}, bytes.NewReader(raw), &out)
			if tc.ok {
				if err != nil || out.String() != "owner_login_and_original_file_verified_and_signed_out\n" {
					t.Fatal("exact HTTPS owner+file proof failed", err)
				}
			} else if err == nil || out.Len() != 0 {
				t.Fatal("unexpected evidence for refused input")
			}
			if (file.Load() > d) != tc.touchesFile || (login.Load() > l) != tc.touchesLogin || (logout.Load() > s) != tc.touchesLogin {
				t.Fatal("unexpected scope or session cleanup")
			}
		})
	}
}
