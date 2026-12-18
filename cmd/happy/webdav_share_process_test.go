package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeWebDAVPublisherAndIndependentReadOnlyClient(t *testing.T) {
	if os.Getenv("HAPPY_WEBDAV_SHARE_STOCK_CURL") != "1" {
		t.Skip("set HAPPY_WEBDAV_SHARE_STOCK_CURL=1 to run the native HTTPS/Curl witness")
	}
	if runtime.GOOS != "linux" {
		t.Skip("native share witness currently uses Linux private-state admission")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("independent DAV client unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "data")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, bytes []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, bytes, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const ownerPassword = "owned native webdav owner fixture"
	const writerPassword = "lantern hickory quartz plum seven"
	const readerPassword = "indigo meadow sundial willow eight"
	const otherPassword = "lagoon orchard violet spruce nine"
	rawPolicy := []byte(`{"version":1,"source":"owned WebDAV role process fixture","license":"CC0","entries":["blocked synthetic password"]}`)
	policy, err := identity.ParsePasswordPolicy(rawPolicy)
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-admin", DisplayName: "Native DAV operator"}, ownerPassword)
	if err == nil {
		_, err = local.Execute(enrollment.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	ca := reloadCA(t, 99)
	managementMaterial, _ := ca.material(t, 100, time.Now().Add(time.Hour))
	managementInput := put("management.json", managementMaterial)
	caPath := put("only-test-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der}))
	policyPath := put("policy.json", rawPolicy)
	reserve := func() (net.Listener, string, string) {
		t.Helper()
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := listener.Addr().String()
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		return listener, address, port
	}
	passive, address, port := reserve()
	businessPort, businessAddr, businessNumber := reserve()
	passive.Close()
	businessPort.Close()
	origin := "https://localhost:" + port
	args := []string{"--data=" + dir, "--listen=" + address, "--management-origin=" + origin, "--management-tls-input=" + managementInput, "--password-policy=" + policyPath}
	child := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	child.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if target := os.Getenv("HAPPY_WEBDAV_SHARE_WITNESS_BINARY"); target != "" {
		child = exec.CommandContext(ctx, target, args...)
	}
	var process bytes.Buffer
	child.Stdout = &process
	child.Stderr = &process
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = child.Process.Signal(os.Interrupt)
		_ = child.Wait()
		if t.Failed() {
			t.Log(strings.TrimSpace(process.String()))
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		res, err := client.Get(origin + "/api/auth/mode")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("native management not ready", err)
		}
	}
	var stamp struct{ SessionStamp, OwnerStamp string }
	call := func(path string, body any, want int) []byte {
		t.Helper()
		method, raw := http.MethodGet, []byte{}
		if body != nil {
			method, raw = http.MethodPost, nil
			raw, _ = json.Marshal(body)
		}
		req, e := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Origin", origin)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if stamp.SessionStamp != "" {
			req.Header.Set("X-Happy-Session", stamp.SessionStamp)
			req.Header.Set("X-Happy-Owner", stamp.OwnerStamp)
		}
		response, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		read, e := io.ReadAll(io.LimitReader(response.Body, 256<<10))
		if e != nil || response.StatusCode != want {
			// No fixture secret is needed to diagnose the stage and status.
			var problem struct{ Code string }
			_ = json.Unmarshal(read, &problem)
			t.Fatalf("%s: got %d, want %d (%s); read error: %v", path, response.StatusCode, want, problem.Code, e)
		}
		return read
	}
	call("/api/login", map[string]string{"username": "fixture-admin", "password": ownerPassword}, 200)
	if json.Unmarshal(call("/api/state", nil, 200), &stamp) != nil || stamp.OwnerStamp == "" || stamp.SessionStamp == "" {
		t.Fatal("native owner authority not established")
	}
	stateVersion := func() uint64 {
		t.Helper()
		var s struct{ Version uint64 }
		if err := json.Unmarshal(call("/api/state", nil, 200), &s); err != nil {
			t.Fatal(err)
		}
		return s.Version
	}
	command := func(path string, planID string) {
		t.Helper()
		call(path, map[string]any{"planId": planID, "key": core.NewID(), "confirm": true}, 200)
	}
	id := func(raw []byte) string {
		t.Helper()
		var dto struct{ ID string }
		if err := json.Unmarshal(raw, &dto); err != nil || dto.ID == "" {
			t.Fatal("missing native management plan identity", err)
		}
		return dto.ID
	}
	const service = "owned-native-webdav"
	var resource core.WebDAVInitPlan
	if err := json.Unmarshal(call("/api/webdav/initialize/preview", map[string]any{"version": stateVersion(), "service": service, "users": []string{"writer", "other"}, "readOnly": []map[string]string{{"username": "reader", "owner": "writer"}}}, 200), &resource); err != nil ||
		len(resource.Subjects) != 3 || resource.Subjects[2].ReadOnlyFor != "writer" {
		t.Fatal("native initializer did not review the exact share", err)
	}
	call("/api/webdav/initialize/execute", map[string]any{"planId": resource.ID, "key": "k-" + strings.Repeat("a", 32), "confirm": true}, 200)
	const businessName = "native-webdav.test"
	businessHost := businessName + ":" + businessNumber
	businessCertKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(101), DNSNames: []string{businessName}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &businessCertKey.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(businessCertKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	command("/api/execute", id(call("/api/certificates/preview", map[string]any{"name": "owned-dav-cert", "pem": certPEM, "enabled": true}, 200)))
	spec := core.Spec{Kind: "webdav", Name: service, Listen: businessAddr, HTTPHost: businessHost, HTTPPathPrefix: "/dav", FrontendProtocol: "https",
		HTTPAuth: &core.BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"},
		WebDAV:   &core.WebDAVPolicy{Version: "private-dav-v1", ResourceID: resource.ResourceID, MaxRequestBytes: 1 << 20, RequestTimeoutSeconds: 10}}
	writer := map[string]string{"username": "writer", "password": writerPassword}
	reader := map[string]string{"username": "reader", "password": readerPassword}
	other := map[string]string{"username": "other", "password": otherPassword}
	apply := func(users []map[string]string) {
		t.Helper()
		stage := id(call("/api/http/auth/stage", map[string]any{"service": service, "users": users}, 200))
		command("/api/execute", id(call("/api/http/auth/preview", map[string]any{"spec": spec, "stageId": stage}, 200)))
	}
	apply([]map[string]string{writer, reader, other})
	material := id(call("/api/http/tls/material", map[string]any{"certificate": "owned-dav-cert", "version": stateVersion(), "keyPEM": keyPEM}, 200))
	tlsReview := id(call("/api/http/tls/preview", map[string]any{"listen": businessAddr, "certificate": "owned-dav-cert", "materialId": material, "enabled": true, "version": stateVersion()}, 200))
	command("/api/http/tls/execute", tlsReview)
	spec.Enabled = true
	apply([]map[string]string{writer, reader, other})
	wire := func(account map[string]string, path, method, want string, extras ...string) []byte {
		t.Helper()
		args := []string{"--silent", "--show-error", "--noproxy", "*", "--max-time", "5", "--cacert", caPath, "--resolve", businessHost + ":127.0.0.1",
			"--user", account["username"] + ":" + account["password"], "--write-out", "\n%{http_code}", "--request", method}
		args = append(args, extras...)
		args = append(args, "https://"+businessHost+path)
		output, err := exec.CommandContext(ctx, curl, args...).Output()
		if err != nil || !bytes.HasSuffix(output, []byte("\n"+want)) {
			t.Fatalf("independent %s %s missed expected status %s: %v", account["username"], method, want, err)
		}
		return output[:len(output)-4]
	}
	const payload = "byte-exact native WebDAV role proof"
	wire(writer, "/dav/shared.txt", "PUT", "201", "--header", "If-None-Match: *", "--data-binary", payload)
	if got := string(wire(reader, "/dav/shared.txt", "GET", "200")); got != payload {
		t.Fatal("read-only client saw different bytes")
	}
	query := `<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getetag/></D:prop></D:propfind>`
	forward := wire(writer, "/dav/", "PROPFIND", "207", "--header", "Depth: 1", "--data-binary", query)
	read := wire(reader, "/dav/", "PROPFIND", "207", "--header", "Depth: 1", "--data-binary", query)
	type davVersion struct {
		Href string `xml:"href"`
		ETag string `xml:"propstat>prop>getetag"`
	}
	parse := func(raw []byte) []davVersion {
		t.Helper()
		var listing struct {
			Rows []davVersion `xml:"response"`
		}
		if e := xml.Unmarshal(raw, &listing); e != nil {
			t.Fatal("independent listing has invalid XML", e)
		}
		slices.SortFunc(listing.Rows, func(a, b davVersion) int { return strings.Compare(a.Href, b.Href) })
		return listing.Rows
	}
	expected := []davVersion{{Href: "/dav/"}, {Href: "/dav/shared.txt", ETag: fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte(payload)))}}
	if !slices.Equal(parse(forward), expected) || !slices.Equal(parse(read), expected) {
		t.Fatal("same collection does not expose matching version metadata to approved credentials")
	}
	stockRclone := os.Getenv("HAPPY_WEBDAV_SHARE_STOCK_RCLONE")
	var rclone func(string, string, ...string) []byte
	if stockRclone != "" {
		if !filepath.IsAbs(stockRclone) {
			t.Fatal("stock rclone witness requires an explicit absolute executable path")
		}
		private := t.TempDir()
		// Stock rclone has no curl-style --resolve. The loopback test
		// relay permits one exact CONNECT target and leaves TLS end to end.
		relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Host != businessHost {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			upstream, err := (&net.Dialer{Timeout: time.Second}).DialContext(r.Context(), "tcp4", businessAddr)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer upstream.Close()
			client, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer client.Close()
			deadline := time.Now().Add(8 * time.Second)
			_ = upstream.SetDeadline(deadline)
			_ = client.SetDeadline(deadline)
			if _, err = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buffered.Flush() != nil {
				return
			}
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(upstream, buffered)
				_ = upstream.(*net.TCPConn).CloseWrite()
				close(done)
			}()
			_, _ = io.Copy(client, upstream)
			_ = client.Close()
			<-done
		}))
		defer relay.Close()
		env := []string{"PATH=/usr/bin:/bin", "HOME=" + private, "XDG_CONFIG_HOME=" + private, "XDG_CACHE_HOME=" + private, "HTTPS_PROXY=" + relay.URL}
		invoke := func(secret string, args ...string) ([]byte, error) {
			t.Helper()
			cmd := exec.CommandContext(ctx, stockRclone, args...)
			cmd.Env = env
			if secret != "" {
				cmd.Stdin = strings.NewReader(secret + "\n")
			}
			return cmd.Output()
		}
		var config strings.Builder
		for _, account := range []map[string]string{reader, other} {
			obscured, err := invoke(account["password"], "obscure", "-")
			if err != nil || len(bytes.TrimSpace(obscured)) == 0 {
				t.Fatal("stock rclone failed to prepare the synthetic password")
			}
			fmt.Fprintf(&config, "[%s]\ntype = webdav\nurl = https://%s/dav/\nvendor = other\nuser = %s\npass = %s\n\n",
				account["username"], businessHost, account["username"], bytes.TrimSpace(obscured))
		}
		configPath := filepath.Join(private, "rclone.conf")
		if err := os.WriteFile(configPath, []byte(config.String()), 0600); err != nil {
			t.Fatal(err)
		}
		rclone = func(stage, rejectedStatus string, args ...string) []byte {
			t.Helper()
			args = append([]string{"--config", configPath, "--ca-cert", caPath, "--contimeout", "4s", "--timeout", "4s",
				"--retries", "1", "--low-level-retries", "1"}, args...)
			out, err := invoke("", args...)
			if rejectedStatus == "" && err == nil {
				return out
			}
			var rejected *exec.ExitError
			if rejectedStatus == "" || !errors.As(err, &rejected) ||
				!bytes.Contains(rejected.Stderr, []byte(rejectedStatus)) || len(out) != 0 {
				t.Fatalf("stock rclone %s did not produce the expected result (status %q): %v", stage, rejectedStatus, err)
			}
			return nil
		}
		const nestedDir, nestedName, nestedBytes = "共享 子目录", "明细 01.bin", "\x00\xff来自私有分享"
		collection := "/dav/" + url.PathEscape(nestedDir)
		wire(writer, collection, "MKCOL", "201")
		nestedUpload := filepath.Join(private, "nested-original.bin")
		if err := os.WriteFile(nestedUpload, []byte(nestedBytes), 0600); err != nil {
			t.Fatal(err)
		}
		wire(writer, collection+"/"+url.PathEscape(nestedName), "PUT", "201", "--header", "If-None-Match: *", "--data-binary", "@"+nestedUpload)
		var listed []struct {
			Name string
			Size int64
		}
		if err := json.Unmarshal(rclone("authenticated listing", "", "lsjson", "--files-only", "reader:"), &listed); err != nil ||
			len(listed) != 1 || listed[0].Name != "shared.txt" || listed[0].Size != int64(len(payload)) {
			t.Fatalf("stock rclone did not list the exact approved directory: %+v (%v)", listed, err)
		}
		if got := string(rclone("authenticated download", "", "cat", "reader:shared.txt")); got != payload {
			t.Fatal("stock rclone downloaded different bytes")
		}
		destination := filepath.Join(private, "retrieved")
		rclone("authenticated recursive copy", "", "copy", "reader:", destination, "--checkers", "1", "--transfers", "1")
		gotNested, err := os.ReadFile(filepath.Join(destination, nestedDir, nestedName))
		if err != nil || string(gotNested) != nestedBytes {
			t.Fatal("stock rclone could not copy the exact Unicode nested path and contents", err)
		}
		gotRoot, err := os.ReadFile(filepath.Join(destination, "shared.txt"))
		if err != nil || string(gotRoot) != payload {
			t.Fatal("stock rclone recursive copy omitted the root file", err)
		}
		var otherFiles []json.RawMessage
		if err := json.Unmarshal(rclone("other account directory", "", "lsjson", "other:"), &otherFiles); err != nil || len(otherFiles) != 0 {
			t.Fatal("stock rclone saw an approved writer file in an unrelated directory")
		}
		localUpload := filepath.Join(private, "blocked.txt")
		if err := os.WriteFile(localUpload, []byte("independent reader upload must fail"), 0600); err != nil {
			t.Fatal(err)
		}
		rclone("reader creation denied", "403", "copyto", localUpload, "reader:blocked.txt")
		wire(writer, "/dav/blocked.txt", "GET", "404")
	}
	wire(other, "/dav/shared.txt", "GET", "404")
	wire(reader, "/dav/shared.txt", "PUT", "403", "--data-binary", "different content")
	wire(reader, "/dav/new.txt", "PUT", "403", "--header", "If-None-Match: *", "--data-binary", "new content")
	wire(reader, "/dav/shared.txt", "DELETE", "403")
	if got := string(wire(writer, "/dav/shared.txt", "GET", "200")); got != payload {
		t.Fatal("denied writes altered the writer data")
	}
	// A stock client can finish a partial download without mixing versions
	// even when the writer replaces the object between range requests.
	const resumePath = "/dav/resume.txt"
	const oldBody = "initial payload must not mix"
	const freshBody = "updated payload replaces it"
	oldTag := fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte(oldBody)))
	freshTag := fmt.Sprintf(`"sha256-%x"`, sha256.Sum256([]byte(freshBody)))
	wire(writer, resumePath, "PUT", "201", "--header", "If-None-Match: *", "--data-binary", oldBody)
	responseHeaders := filepath.Join(dir, "curl-range-headers")
	pinnedRange := func(request, contentRange string) []byte {
		t.Helper()
		got := wire(reader, resumePath, "GET", "206", "--header", "If-Match: "+oldTag,
			"--range", request, "--dump-header", responseHeaders)
		headers, err := os.ReadFile(responseHeaders)
		want := "content-range: " + contentRange + "\r\n"
		if err != nil || !strings.Contains(strings.ToLower(string(headers)), want) {
			t.Fatal("pinned range did not describe the expected byte interval", err)
		}
		return got
	}
	partial := pinnedRange("0-6", fmt.Sprintf("bytes 0-6/%d", len(oldBody)))
	remainder := pinnedRange("7-", fmt.Sprintf("bytes 7-%d/%d", len(oldBody)-1, len(oldBody)))
	if string(partial)+string(remainder) != oldBody {
		t.Fatal("pinned ranges did not reconstruct the exact original file")
	}
	wire(writer, resumePath, "PUT", "204", "--header", "If-Match: "+oldTag, "--data-binary", freshBody)
	wire(reader, resumePath, "GET", "412", "--header", "If-Match: "+oldTag, "--range", "7-")
	if got := string(wire(reader, resumePath, "GET", "200", "--header", "If-Match: "+freshTag)); got != freshBody {
		t.Fatal("a fresh pinned download did not return the exact replacement")
	}
	t.Log("stock curl reconstructed exact pinned ranges, rejected stale ETag after replacement, and read the fresh pinned version")

	apply([]map[string]string{writer, other})
	wire(reader, "/dav/shared.txt", "GET", "401")
	if rclone != nil {
		rclone("retired reader denied", "401", "cat", "reader:shared.txt")
	}
	apply([]map[string]string{writer, reader, other})
	wire(reader, "/dav/shared.txt", "GET", "401")
	if rclone != nil {
		rclone("re-added username cannot reclaim retired share", "401", "cat", "reader:shared.txt")
	}
	if got := string(wire(writer, "/dav/shared.txt", "GET", "200")); got != payload {
		t.Fatal("retiring the reader changed writer data")
	}

	// A stopped existing resource can explicitly add a new read-only
	// account without rebuilding the directory or reusing a retired identity.
	const grantRoute = "/api/webdav/reader/preview"
	lateReader := map[string]string{"username": "late-reader", "password": "tulip rail copper ocean thirteen"}
	draft := func(resourceID, username, target string) map[string]any {
		return map[string]any{"service": service, "resourceId": resourceID, "version": stateVersion(),
			"reader": map[string]string{"username": username, "owner": target}}
	}
	call(grantRoute, draft(resource.ResourceID, lateReader["username"], "writer"), 409)
	spec.Enabled = false
	apply([]map[string]string{writer, reader, other})
	call(grantRoute, draft(resource.ResourceID, "reader", "writer"), 400)
	call(grantRoute, draft(resource.ResourceID, lateReader["username"], "reader"), 400)
	call(grantRoute, draft("dav-"+strings.Repeat("f", 32), lateReader["username"], "writer"), 409)
	startUsers := []map[string]string{writer, reader, other, lateReader}
	staleStage := id(call("/api/http/auth/stage", map[string]any{"service": service, "users": startUsers}, 200))
	var grant core.WebDAVInitPlan
	if e := json.Unmarshal(call(grantRoute, draft(resource.ResourceID, lateReader["username"], "writer"), 200), &grant); e != nil ||
		grant.Operation != "webdav.grant_reader" || grant.ResourceID != resource.ResourceID || len(grant.Subjects) != 2 ||
		grant.Subjects[0] != resource.Subjects[0] || grant.Subjects[1].Username != lateReader["username"] ||
		grant.Subjects[1].ReadOnlyFor != "writer" {
		t.Fatalf("did not review the exact existing resource, original writer and new read-only identity: %+v %v", grant, e)
	}
	executeGrant := func(digest string, confirm bool, status int) []byte {
		return call("/api/webdav/reader/execute", map[string]any{"planId": grant.ID, "digest": digest, "key": "k-" + strings.Repeat("d", 32), "confirm": confirm}, status)
	}
	executeGrant(grant.Digest, false, 400)
	executeGrant(strings.Repeat("f", 64), true, 409)
	executeGrant(grant.Digest, true, 200)
	executeGrant(grant.Digest, true, 409)
	var receipt core.Job
	if e := json.Unmarshal(call("/api/webdav/initialize/receipt", map[string]string{"planId": grant.ID}, 200), &receipt); e != nil ||
		receipt.Operation != grant.Operation || receipt.PlanID != grant.ID || receipt.Digest != grant.Digest || receipt.Status != "succeeded" {
		t.Fatalf("missing exact durable grant receipt: %+v %v", receipt, e)
	}
	var summaries []core.WebDAVResourceSummary
	if e := json.Unmarshal(call("/api/webdav/resources", map[string]any{}, 200), &summaries); e != nil || len(summaries) != 1 ||
		summaries[0].ResourceID != resource.ResourceID || len(summaries[0].Subjects) != 4 ||
		summaries[0].Subjects[0] != resource.Subjects[0] || summaries[0].Subjects[3] != grant.Subjects[1] {
		t.Fatalf("grant did not preserve the original directory and writer or did not read back: %+v %v", summaries, e)
	}
	var saved struct{ Services []core.Spec }
	if e := json.Unmarshal(call("/api/state", nil, 200), &saved); e != nil {
		t.Fatal(e)
	}
	stopped := false
	for _, entry := range saved.Services {
		if entry.Name == service && entry.WebDAV != nil && entry.WebDAV.ResourceID == resource.ResourceID {
			stopped = !entry.Enabled
		}
	}
	if !stopped {
		t.Fatal("grant did not preserve the exact stopped service")
	}
	spec.Enabled = true
	call("/api/http/auth/preview", map[string]any{"spec": spec, "stageId": staleStage}, 400)
	apply(startUsers)
	if got := string(wire(lateReader, "/dav/shared.txt", "GET", "200")); got != payload {
		t.Fatal("new approved reader did not download the existing writer's original file")
	}
	wire(lateReader, "/dav/shared.txt", "PUT", "403", "--data-binary", "new unauthorized content")
	wire(other, "/dav/shared.txt", "GET", "404")
	wire(reader, "/dav/shared.txt", "GET", "401")
	if got := string(wire(writer, "/dav/shared.txt", "GET", "200")); got != payload {
		t.Fatal("adding a reader changed existing data")
	}
	wire(writer, "/dav/writer-still-writes.txt", "PUT", "201", "--header", "If-None-Match: *", "--data-binary", payload)
	if got := string(wire(lateReader, "/dav/writer-still-writes.txt", "GET", "200")); got != payload {
		t.Fatal("writer lost write access or newly written data was not shared with the new reader")
	}
	// Real DAV clients commonly send an absolute HTTPS Destination rather
	// than a path. Exercise that request on the same owned mounted service.
	const source = "/dav/stock-move-source.txt"
	const destination = "/dav/stock-move-target.txt"
	const unapproved = "/dav/stock-move-unapproved.txt"
	wire(writer, source, "PUT", "201", "--header", "If-None-Match: *", "--data-binary", payload)
	destinationHeader := func(path string) string { return "Destination: https://" + businessHost + path }
	wire(writer, source, "MOVE", "400", "--header", "Destination: https://other.invalid"+destination)
	wire(writer, source, "MOVE", "400", "--header", destinationHeader("/outside-webdav/stock-move-target.txt"))
	wire(writer, destination, "GET", "404")
	if got := string(wire(writer, source, "GET", "200")); got != payload {
		t.Fatal("an unapproved destination changed the original file")
	}
	wire(writer, source, "MOVE", "201", "--header", destinationHeader(destination), "--header", "Overwrite: F")
	wire(lateReader, destination, "MOVE", "403", "--header", destinationHeader(unapproved))
	for _, account := range []map[string]string{writer, lateReader} {
		wire(account, source, "GET", "404")
		wire(account, unapproved, "GET", "404")
		if got := string(wire(account, destination, "GET", "200")); got != payload {
			t.Fatal("approved move did not preserve the exact file")
		}
	}
}
