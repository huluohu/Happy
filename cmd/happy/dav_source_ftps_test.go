package main

import (
	"bufio"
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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
)

func TestNativeDAVFTPSProtectedReadOnlySnapshot(t *testing.T) {
	testNativeDAVFTPS(t, false, "wire")
}
func TestNativeDAVFTPSLiveMountedFolder(t *testing.T) {
	testNativeDAVFTPS(t, true, "wire")
}
func TestNativeDAVFTPSImplicitStockClient(t *testing.T) {
	testNativeDAVFTPS(t, true, "implicit")
}
func TestNativeDAVFTPSExplicitStockClient(t *testing.T) {
	testNativeDAVFTPS(t, true, "explicit")
}
func TestNativeDAVFTPSPrivateProfileReview(t *testing.T) {
	testNativeDAVFTPS(t, true, "private-review")
}
func testNativeDAVFTPS(t *testing.T, live bool, clientMode string) {
	implicit := clientMode == "implicit"
	stock := implicit || clientMode == "explicit"
	const name = "审计 Q4.bin"
	const raw = "\x00\xffnative FTP proof"
	const updated = "\x00changed live proof\xff"
	const nestedName = "子目录 报表.bin"
	const nestedRaw = "nested live file"
	var changed, badTag atomic.Bool
	var gets atomic.Int32
	const folder = "/owned/Q4/"
	const user = "ftp-reader"
	const password = "Fixture_FTPS_Only_7o12_Business_Secret"
	const upstreamPassword = "separate owned DAV fixture"
	var calls, writes atomic.Int32
	var drift atomic.Bool
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestNo := calls.Add(1)
		content, tag := raw, `"data-v1"`
		if changed.Load() {
			content, tag = updated, `"data-v2"`
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != "dav-reader" || p != upstreamPassword {
			t.Error("wrong WebDAV authority")
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == folder && r.Method == "PROPFIND" && r.Header.Get("Depth") == "1" {
			w.WriteHeader(207)
			listing := `<d:multistatus xmlns:d="DAV:"><d:response><d:href>/owned/Q4/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/owned/Q4/%E5%AE%A1%E8%AE%A1%20Q4.bin</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>"data-v1"</d:getetag></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/owned/Q4/secret/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`
			if live {
				listing = strings.ReplaceAll(listing, `"data-v1"</d:getetag>`, tag+fmt.Sprintf("</d:getetag><d:getcontentlength>%d</d:getcontentlength>", len(content)))
			}
			if drift.Load() && requestNo == 3 {
				listing = strings.ReplaceAll(listing, "data-v1", "data-v2")
			}
			io.WriteString(w, listing)
			return
		}
		if live && r.Method == "PROPFIND" && r.URL.Path == folder+"secret/" && r.Header.Get("Depth") == "1" {
			w.WriteHeader(207)
			fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:"><d:response><d:href>/owned/Q4/secret/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/owned/Q4/secret/%%E5%%AD%%90%%E7%%9B%%AE%%E5%%BD%%95%%20%%E6%%8A%%A5%%E8%%A1%%A8.bin</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>"nested"</d:getetag><d:getcontentlength>%d</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, len(nestedRaw))
			return
		}
		if live && r.Method == "GET" && r.URL.Path == folder+"secret/"+nestedName && r.Header.Get("If-Match") == `"nested"` {
			gets.Add(1)
			w.Header().Set("ETag", `"nested"`)
			io.WriteString(w, nestedRaw)
			return
		}
		if r.Method == "GET" && r.URL.Path == folder+name && r.Header.Get("If-Match") == tag {
			gets.Add(1)
			if badTag.Load() {
				tag = `"unexpected"`
			}
			w.Header().Set("ETag", tag)
			io.WriteString(w, content)
			return
		}
		if r.Method != "GET" && r.Method != "PROPFIND" {
			writes.Add(1)
		}
		t.Errorf("unexpected upstream %s %s", r.Method, r.URL.Path)
		w.WriteHeader(404)
	}))
	defer source.Close()
	dir := func() string {
		p := t.TempDir()
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	data, reader, private := dir(), dir(), dir()
	ports := []net.Listener{}
	for i := 0; i < 3; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, l)
		defer l.Close()
	}
	mgmt, control := ports[0].Addr().String(), ports[1].Addr().String()
	passive := ports[2].Addr().(*net.TCPAddr).Port
	_, port, _ := net.SplitHostPort(mgmt)
	for _, l := range ports {
		l.Close()
	}
	registry, err := core.OpenNativeDAVRegistry(data, port)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := registry.Prepare(source.URL+"/owned/", source.Certificate(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err = registry.Publish(selection); err != nil {
		t.Fatal(err)
	}
	id, err := registry.SourceID(selection)
	if err != nil {
		t.Fatal(err)
	}
	keep := func(path string, data any) {
		t.Helper()
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	keep(filepath.Join(reader, id+".json"), map[string]string{"endpoint": selection.Collection, "caSHA256": fmt.Sprintf("%x", sha256.Sum256(selection.CA)), "username": "dav-reader", "password": upstreamPassword})
	profile := filepath.Join(private, "profile.json")
	account := filepath.Join(private, "account.json")
	tlsPath := filepath.Join(private, "tls.json")
	profileObject := map[string]any{"version": 1, "sourceId": id, "folder": []string{"Q4"}, "controlListen": control, "passiveFirst": passive, "passiveLast": passive}
	if live {
		profileObject["mode"] = "live"
	}
	if stock {
		profileObject["tlsMode"] = clientMode
	}
	if clientMode == "private-review" {
		_, cp, _ := net.SplitHostPort(control)
		profileObject["controlListen"] = "192.168.254.253:" + cp
		profileObject["privateClient"] = "192.168.254.252"
	}
	keep(profile, profileObject)
	keep(account, map[string]string{"username": user, "password": password})
	authority := reloadCA(t, 1)
	keypair, _ := authority.material(t, 2, time.Now().Add(time.Hour))
	if err = os.WriteFile(tlsPath, keypair, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	command := func(action, approve string) *exec.Cmd {
		args := []string{davSourceFTPSCommand, "--action=" + action, "--data=" + data, "--listen=" + mgmt, "--profile=" + profile, "--reader-dir=" + reader, "--account=" + account, "--tls=" + tlsPath}
		if approve != "" {
			args = append(args, "--approve="+approve)
		}
		if bin := os.Getenv("HAPPY_DAV_FTPS_WITNESS_BINARY"); bin != "" {
			return exec.CommandContext(ctx, bin, args...)
		}
		c := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
		c.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
		return c
	}
	type state struct {
		State, Approve, Listener, Mode, Client, TLSMode string
		Files, SkippedDirectories                       int
	}
	if clientMode == "private-review" {
		// A stock local TLS identity must not be reused for a private listener.
		if _, e := command("inspect", "").Output(); e == nil || calls.Load() != 0 {
			t.Fatal("private review accepted missing IP SAN", e)
		}
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(9), IPAddresses: []net.IP{net.ParseIP("192.168.254.253")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, authority.cert, &key.PublicKey, authority.key)
		if e != nil {
			t.Fatal(e)
		}
		priv, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		full := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.der})...)
		keep(tlsPath, map[string]string{"certificatePEM": string(full), "privateKeyPEM": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))})
		witness := func() state {
			t.Helper()
			out, e := command("inspect", "").Output()
			var result state
			if e != nil || json.Unmarshal(out, &result) != nil || result.Approve == "" || result.Listener != profileObject["controlListen"] || result.Client != profileObject["privateClient"] || result.TLSMode != "explicit" || calls.Load() != 0 {
				t.Fatalf("bad offline private review: %s %v", out, e)
			}
			return result
		}
		first := witness()
		profileObject["privateClient"] = "192.168.254.251"
		keep(profile, profileObject)
		if first.Approve == witness().Approve {
			t.Fatal("client admission change did not invalidate approval")
		}
		if _, e := command("serve", first.Approve).Output(); e == nil || calls.Load() != 0 {
			t.Fatal("stale client scope contacted upstream", e)
		}
		for _, invalid := range []string{"192.168.254.0/24", "0.0.0.0", "8.8.8.8", "::ffff:192.168.254.251", "192.168.254.253", "127.0.0.1"} {
			profileObject["privateClient"] = invalid
			keep(profile, profileObject)
			if _, e := command("inspect", "").Output(); e == nil || calls.Load() != 0 {
				t.Fatal("inadmissible client profile", invalid, e)
			}
		}
		return // This managed host does not have an approved RFC1918 interface.
	}
	b, err := command("inspect", "").Output()
	var preview state
	if err != nil || json.Unmarshal(b, &preview) != nil || preview.Approve == "" || calls.Load() != 0 {
		t.Fatal("invalid offline review", err, string(b))
	}
	if _, err = command("serve", strings.Repeat("0", 64)).Output(); err == nil || calls.Load() != 0 {
		t.Fatal("unapproved serve contacted upstream", err)
	}
	if !live {
		drift.Store(true)
		if _, err = command("serve", preview.Approve).Output(); err == nil || calls.Load() != 3 {
			t.Fatal("source listing drift must refuse to open a listener", err, calls.Load())
		}
		if c, e := net.DialTimeout("tcp4", control, time.Second); e == nil {
			c.Close()
			t.Fatal("incomplete capture opened a listener")
		}
		drift.Store(false)
		calls.Store(0)
	}
	worker := command("serve", preview.Approve)
	out, err := worker.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	worker.Stderr = &stderr
	if err = worker.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if worker.ProcessState == nil {
			_ = worker.Process.Kill()
			_ = worker.Wait()
		}
		if t.Failed() {
			t.Log(stderr.String())
		}
	}()
	line, err := bufio.NewReader(out).ReadBytes('\n')
	var ready state
	expectedMode, initialCalls, skip := "snapshot", int32(3), 1
	if live {
		expectedMode, initialCalls, skip = "live", 1, 0
	}
	if err != nil || json.Unmarshal(line, &ready) != nil || ready.State != "listening" || ready.Mode != expectedMode || ready.Files != 1 || ready.SkippedDirectories != skip || ready.Listener != control || calls.Load() != initialCalls {
		t.Fatalf("share not live as expected: %s %d %v", line, calls.Load(), err)
	}
	if stock {
		path, e := exec.LookPath("curl")
		if e != nil {
			t.Skip("stock curl FTPS client is required")
		}
		trust := filepath.Join(private, "ca.pem")
		if e = os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.cert.Raw}), 0600); e != nil {
			t.Fatal(e)
		}
		_, ctrlPort, _ := net.SplitHostPort(control)
		run := func(want bool, uri string, extra ...string) []byte {
			t.Helper()
			args := []string{"-q", "--config", "-", "--noproxy", "*", "--connect-timeout", "2", "--max-time", "6", "--tlsv1.3", "--silent", "--show-error", "--ssl-reqd", "--cacert", trust, "--resolve", "localhost:" + ctrlPort + ":127.0.0.1"}
			c := exec.CommandContext(ctx, path, append(append(args, extra...), uri)...)
			c.Stdin = strings.NewReader("user = \"" + user + ":" + password + "\"\n")
			out, e := c.CombinedOutput()
			if (e == nil) != want {
				t.Fatalf("stock curl outcome %t: %v: %s", want, e, out)
			}
			return out
		}
		scheme := "ftp"
		if implicit {
			scheme = "ftps"
		}
		base := scheme + "://localhost:" + ctrlPort + "/"
		if b := run(true, base, "--list-only"); !bytes.Contains(b, []byte(name)) {
			t.Fatalf("wrong live listing: %q", b)
		}
		if b := run(true, base, "--disable-epsv", "--list-only"); !bytes.Contains(b, []byte(name)) {
			t.Fatalf("wrong PASV listing: %q", b)
		}
		changed.Store(true)
		if b := run(true, base+url.PathEscape(name)); string(b) != updated {
			t.Fatal("curl did not retrieve exact updated bytes")
		}
		if b := run(true, base+"secret/"+url.PathEscape(nestedName)); string(b) != nestedRaw {
			t.Fatal("curl failed to retrieve nested bytes")
		}
		local := filepath.Join(private, "send.bin")
		if e := os.WriteFile(local, []byte("denied content"), 0600); e != nil {
			t.Fatal(e)
		}
		run(false, base+"new.bin", "--upload-file", local)
		if writes.Load() != 0 {
			t.Fatal("read-only client mutated upstream")
		}
		if e := os.Remove(account); e != nil {
			t.Fatal(e)
		}
		if e := worker.Wait(); e == nil {
			t.Fatal("retired service exited with success")
		}
		run(false, base, "--list-only")
		return
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.cert)
	clientTLS := &tls.Config{RootCAs: pool, ServerName: "localhost", ClientSessionCache: tls.NewLRUClientSessionCache(8), MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	open := func(pass string, want int) (net.Conn, *textproto.Conn) {
		t.Helper()
		tcp, err := net.DialTimeout("tcp4", control, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tcp.Close() })
		tcp.SetDeadline(time.Now().Add(12 * time.Second))
		ctrl := textproto.NewConn(tcp)
		read := func(code int) {
			t.Helper()
			if _, _, err := ctrl.ReadResponse(code); err != nil {
				t.Fatal(err)
			}
		}
		send := func(line string, code int) {
			t.Helper()
			if err := ctrl.PrintfLine("%s", line); err != nil {
				t.Fatal(err)
			}
			read(code)
		}
		read(220)
		send("AUTH TLS", 234)
		tl := tls.Client(tcp, clientTLS)
		if err := tl.Handshake(); err != nil {
			t.Fatal(err)
		}
		ctrl = textproto.NewConn(tl)
		send("USER "+user, 331)
		send("PASS "+pass, want)
		return tl, ctrl
	}
	rejected, _ := open(upstreamPassword, 530)
	rejected.Close()
	session, ctrl := open(password, 230)
	defer session.Close()
	send := func(line string, want int) string {
		t.Helper()
		if err := ctrl.PrintfLine("%s", line); err != nil {
			t.Fatal(err)
		}
		_, msg, err := ctrl.ReadResponse(want)
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		return msg
	}
	send("PBSZ 0", 200)
	send("PROT P", 200)
	send("TYPE I", 200)
	pull := func(line string) []byte {
		t.Helper()
		vals := strings.Split(send("EPSV", 229), "|")
		if len(vals) < 4 {
			t.Fatal(vals)
		}
		d, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", vals[3]), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		d.SetDeadline(time.Now().Add(6 * time.Second))
		secured := tls.Client(d, clientTLS)
		send(line, 150)
		if err = secured.Handshake(); err != nil || !secured.ConnectionState().DidResume {
			t.Fatal("data not protected and control-bound", err)
		}
		body, err := io.ReadAll(secured)
		secured.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = ctrl.ReadResponse(226); err != nil {
			t.Fatal(err)
		}
		return body
	}
	listing := pull("LIST")
	if !bytes.Contains(listing, []byte(name)) || (bytes.Contains(listing, []byte("secret")) != live) || bytes.Contains(listing, []byte("manifest.json")) {
		t.Fatal("wrong data listing", string(listing))
	}
	machine := pull("MLSD")
	if !bytes.Contains(machine, []byte(name)) || (bytes.Contains(machine, []byte("secret")) != live) {
		t.Fatal("wrong machine listing", string(machine))
	}
	if body := pull("RETR " + name); !bytes.Equal(body, []byte(raw)) {
		t.Fatal("exact FTPS bytes changed", body)
	}
	if live {
		if gets.Load() != 1 {
			t.Fatal("listing fetched data", gets.Load())
		}
		changed.Store(true)
		if size := send("SIZE "+name, 213); size != strconv.Itoa(len(updated)) {
			t.Fatal("old advertised version", size)
		}
		if body := pull("RETR " + name); !bytes.Equal(body, []byte(updated)) {
			t.Fatal("reader needed a restart", body)
		}
		badTag.Store(true)
		send("RETR "+name, 550)
		badTag.Store(false)
		send("CWD secret", 250)
		if nested := pull("MLSD"); !bytes.Contains(nested, []byte(nestedName)) {
			t.Fatal("nested list", string(nested))
		}
		if body := pull("RETR " + nestedName); !bytes.Equal(body, []byte(nestedRaw)) {
			t.Fatal("nested read", body)
		}
		send("CWD /", 250)
		send("CWD /../outside", 550)
	} else {
		send("CWD secret", 550)
	}
	beforeWrites := calls.Load()
	send("DELE "+name, 550)
	send("STOR "+name, 550)
	send("MKD extra", 550)
	if calls.Load() != beforeWrites {
		t.Fatal("denied mutations touched the upstream")
	}
	expectedData := raw
	if live {
		expectedData = updated
	}
	if size := send("SIZE "+name, 213); size != strconv.Itoa(len(expectedData)) {
		t.Fatal("wrong size", size)
	}
	if (!live && calls.Load() != 3) || writes.Load() != 0 {
		t.Fatal("FTPS client caused extra upstream opens", calls.Load(), writes.Load())
	}
	if err = os.Remove(account); err != nil {
		t.Fatal(err)
	}
	if err = worker.Wait(); err == nil {
		t.Fatal("deleted account did not retire share")
	}
	session.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, err = session.Read(one[:]); err == nil {
		t.Fatal("retired account kept control connection")
	}
	if c, e := net.DialTimeout("tcp4", control, time.Second); e == nil {
		c.Close()
		t.Fatal("listener survived retirement")
	}
}
