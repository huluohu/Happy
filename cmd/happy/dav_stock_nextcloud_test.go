package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

// This optional witness connects only to a disposable local Nextcloud fixture.
// It is not an ordinary test-suite dependency and never opens a public endpoint.
func TestNextcloudRegisteredFileMoveThroughBrowser(t *testing.T) {
	descriptor, binary := os.Getenv("HAPPY_NEXTCLOUD_WITNESS"), os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY")
	if descriptor == "" {
		t.Skip("no owned Nextcloud fixture")
	}
	if !filepath.IsAbs(descriptor) || !filepath.IsAbs(binary) {
		t.Fatal("proof requires private fixture and exact Happy binary")
	}
	st, err := os.Lstat(descriptor)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() < 1 || st.Size() > 8<<10 {
		t.Fatal("fixture descriptor must be private")
	}
	raw, err := os.ReadFile(descriptor)
	if err != nil {
		t.Fatal("cannot read fixture descriptor")
	}
	var setting struct{ Endpoint, CA, Reader, Writer string }
	if json.Unmarshal(raw, &setting) != nil ||
		!regexp.MustCompile(`^https://127\.0\.0\.1:[1-9][0-9]{0,4}/remote\.php/dav/files/interop/$`).MatchString(setting.Endpoint) ||
		!filepath.IsAbs(setting.CA) || len(setting.Reader) < 20 || len(setting.Writer) < 20 || setting.Reader == setting.Writer {
		t.Fatal("invalid owned Nextcloud fixture descriptor")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	ca, err := os.ReadFile(setting.CA)
	if err != nil {
		t.Fatal(err)
	}
	caBytes, _ := pem.Decode(ca)
	if caBytes == nil || caBytes.Type != "CERTIFICATE" {
		t.Fatal("missing provider CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid provider CA")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	provider := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const filename = "浏览器 审计.bin"
	old, newDir := "待处理", "已归档"
	storage := func(directory, method string, body io.Reader, wanted int) ([]byte, http.Header) {
		t.Helper()
		address, _ := url.Parse(setting.Endpoint)
		address.Path += directory + "/" + filename
		req, err := http.NewRequestWithContext(ctx, method, address.String(), body)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("interop", setting.Reader)
		if method == "PROPFIND" {
			req.Header.Set("Depth", "0")
			req.Header.Set("Content-Type", "application/xml")
		}
		resp, err := provider.Do(req)
		if err != nil {
			t.Fatal("provider call:", err)
		}
		defer resp.Body.Close()
		value, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		if err != nil || resp.StatusCode != wanted {
			t.Fatalf("provider %s response: HTTP %d, read error %v", method, resp.StatusCode, err)
		}
		return value, resp.Header.Clone()
	}
	identityOf := func(directory string) string {
		t.Helper()
		xmlBody := strings.NewReader(`<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:fileid/></d:prop></d:propfind>`)
		raw, _ := storage(directory, "PROPFIND", xmlBody, 207)
		var reply struct {
			Responses []struct {
				Stat []struct {
					Props struct {
						ID string `xml:"http://owncloud.org/ns fileid"`
					} `xml:"DAV: prop"`
				} `xml:"DAV: propstat"`
			} `xml:"DAV: response"`
		}
		if xml.Unmarshal(raw, &reply) != nil || len(reply.Responses) != 1 {
			t.Fatal("invalid provider file identity")
		}
		for _, row := range reply.Responses[0].Stat {
			if row.Props.ID != "" {
				return row.Props.ID
			}
		}
		t.Fatal("missing provider file identity")
		return ""
	}
	before := identityOf(old)
	content, _ := storage(old, http.MethodGet, nil, 200)
	if len(content) != 20224 {
		t.Fatal("unexpected seed fixture")
	}
	storage(newDir, http.MethodHead, nil, 404)

	base := filepath.Join(t.TempDir(), "private")
	if err = os.Mkdir(base, 0700); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(base, "state")
	if err = os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	caHappy := reloadCA(t, 42)
	fileTLS, _ := caHappy.material(t, 43, time.Now().Add(time.Hour))
	paths := map[string][]byte{"tls.json": fileTLS, "own-ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caHappy.der})}
	hash := sha256.Sum256(caBytes.Bytes)
	for p, key := range map[string]string{"read.json": setting.Reader, "write.json": setting.Writer} {
		paths[p], _ = json.Marshal(map[string]string{"endpoint": setting.Endpoint, "caSHA256": hex.EncodeToString(hash[:]), "username": "interop", "password": key})
	}
	for p, raw := range paths {
		if err = os.WriteFile(filepath.Join(base, p), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	certificate, err := x509.ParseCertificate(caBytes.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"read.json", "write.json"} {
		if _, err = core.LoadNativeDAVSourceCredentials(filepath.Join(base, name), private, setting.Endpoint, certificate, false); err != nil {
			t.Fatalf("fixture credential admission: %v", err)
		}
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned DAV fixture","license":"CC0","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := core.OpenLocalIdentity(filepath.Join(private, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := owner.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "dav-owner", DisplayName: "DAV owner"}, "owned DAV fixture passphrase")
	if err == nil {
		_, err = owner.Execute(plan.ID, true)
	}
	owner.Close()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	port := strings.TrimPrefix(listen, "127.0.0.1:")
	l.Close()
	if output, err := exec.CommandContext(ctx, binary, "dav-source-register", "--data="+private, "--listen="+listen, "--collection="+setting.Endpoint, "--ca="+setting.CA).CombinedOutput(); err != nil {
		t.Fatalf("owned Nextcloud source not registered: %v %s", err, output)
	}
	origin := "https://localhost:" + port
	recovery := filepath.Join(base, "recovery")
	if err = os.Mkdir(recovery, 0700); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, binary, "--data="+private, "--listen="+listen, "--management-origin="+origin, "--management-tls-input="+filepath.Join(base, "tls.json"),
		"--files-dav-registered", "--files-dav-credential="+filepath.Join(base, "read.json"), "--files-dav-rename-credential="+filepath.Join(base, "write.json"),
		"--files-dav-mkdir-credential="+filepath.Join(base, "write.json"), "--files-dav-create-credential="+filepath.Join(base, "write.json"),
		"--files-dav-delete-credential="+filepath.Join(base, "write.json"), "--files-dav-delete-recovery-dir="+recovery)
	var output bytes.Buffer
	command.Stdout, command.Stderr = &output, &output
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Signal(os.Interrupt)
		_ = command.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	caPool := x509.NewCertPool()
	caPool.AddCert(caHappy.cert)
	ownerTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12}}
	defer ownerTransport.CloseIdleConnections()
	ownerClient := &http.Client{Transport: ownerTransport, Timeout: time.Second}
	max := time.Now().Add(7 * time.Second)
	for {
		response, e := ownerClient.Get(origin + "/api/auth/mode")
		if e == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(max) {
			t.Fatal("local Happy did not become ready")
		}
		time.Sleep(25 * time.Millisecond)
	}
	browser := exec.CommandContext(ctx, "python3", "../../scripts/interop/webdav-move/browser.py", origin, filepath.Join(base, "own-ca.pem"), filename, "/"+old, "/"+newDir)
	proof, err := browser.CombinedOutput()
	if err != nil || !bytes.Contains(proof, []byte("CHROMIUM-TRUSTED-WEBDAV-MOVE-PASS")) {
		t.Fatalf("browser witness: %v %s", err, proof)
	}
	t.Log(strings.TrimSpace(string(proof)))
	storage(old, http.MethodHead, nil, 404)
	moved, _ := storage(newDir, http.MethodGet, nil, 200)
	if after := identityOf(newDir); !bytes.Equal(content, moved) || before != after {
		t.Fatal("Nextcloud did not preserve bytes and file identity")
	}
	t.Logf("STOCK-NEXTCLOUD-BROWSER-SAME-ID-PASS id=%s sha256=%x", before, sha256.Sum256(moved))

	lifecycleFolder := "浏览器 生命周期 " + core.NewID()[:8]
	lifecycle := exec.CommandContext(ctx, "python3", "../../scripts/interop/webdav-move/nextcloud_lifecycle.py", origin, filepath.Join(base, "own-ca.pem"), lifecycleFolder)
	witness, err := lifecycle.CombinedOutput()
	if err != nil || !bytes.Contains(witness, []byte("STOCK-NEXTCLOUD-BROWSER-FILE-LIFECYCLE-PASS")) {
		t.Fatalf("file lifecycle witness: %v %s", err, witness)
	}
	t.Log(strings.TrimSpace(string(witness)))
	// The restored sibling lives on the independent provider; the browser
	// receipt alone is not evidence of the final bytes.
	copyAddress, _ := url.Parse(setting.Endpoint)
	copyAddress.Path += "已归档/" + lifecycleFolder + "/恢复 副本.bin"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, copyAddress.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("interop", setting.Reader)
	resp, err := provider.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	restore, err := io.ReadAll(io.LimitReader(resp.Body, 12000))
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || len(restore) != 8192 {
		t.Fatal("restore missing from independent provider", err)
	}
	for i, value := range restore {
		if byte(i*3) != value {
			t.Fatal("provider restore bytes differ")
		}
	}
	saved, err := os.ReadDir(recovery)
	if err != nil || len(saved) != 1 || len(saved[0].Name()) != 64 {
		t.Fatal("restore did not retain private backup", err)
	}
	retained, err := os.ReadFile(filepath.Join(recovery, saved[0].Name(), "file"))
	if err != nil || !bytes.Equal(retained, restore) {
		t.Fatal("retained backup did not match restored bytes", err)
	}
	copyAddress.Path = strings.TrimSuffix(copyAddress.Path, "恢复 副本.bin") + "待恢复 文档.bin"
	original, err := http.NewRequestWithContext(ctx, http.MethodHead, copyAddress.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	original.SetBasicAuth("interop", setting.Reader)
	missing, err := provider.Do(original)
	if err != nil {
		t.Fatal(err)
	}
	missing.Body.Close()
	if missing.StatusCode != 404 {
		t.Fatal("restore-as-copy recreated original path")
	}

}
