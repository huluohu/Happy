package main

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDAVSourceRegistrationOfflineRejectsConflictsAndMalformedState(t *testing.T) {
	var requests atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(204)
	}))
	defer upstream.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "upstream.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	const optionalPort = "1"
	listen := "127.0.0.1:" + optionalPort
	differentCollection := upstream.URL + "/other/"
	selection := upstream.URL + "/archives/"
	args := func(url, bind string) []string {
		return []string{"--data=" + dir, "--listen=" + bind, "--collection=" + url, "--ca=" + ca}
	}
	withOutput := func(url, bind string) (string, error) {
		var out bytes.Buffer
		e := runDAVSourceRegister(args(url, bind), &out)
		return out.String(), e
	}
	if receipt, err := withOutput(selection, strings.TrimPrefix(upstream.URL, "https://")); err == nil || receipt != "" {
		t.Fatal("registration accepted the management port")
	}
	if receipt, err := withOutput(selection, "0.0.0.0:"+optionalPort); err == nil || receipt != "" {
		t.Fatal("registration accepted a non-loopback management listen")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := withOutput(selection, listen); err == nil {
		t.Fatal("registration accepted an exposed directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if receipt, err := withOutput(selection, listen); err != nil || receipt != "dav-source registered; native restart required\n" {
		t.Fatalf("valid registration failed: %v %q", err, receipt)
	}
	if receipt, err := withOutput(differentCollection, listen); err == nil || err.Error() != "dav_source_already_registered" || receipt != "" {
		t.Fatalf("conflicting selection: %v %q", err, receipt)
	}
	if got, cert, err := loadRegisteredDAVSource(dir, optionalPort); err != nil || got != selection || !bytes.Equal(cert.Raw, upstream.Certificate().Raw) {
		t.Fatalf("original registration not retained: %q %v", got, err)
	}
	if _, _, err := loadRegisteredDAVSource(dir, upstream.URL[strings.LastIndex(upstream.URL, ":")+1:]); err == nil {
		t.Fatal("startup failed to recheck the chosen management port")
	}
	p := filepath.Join(dir, davSourceRegistrationFile)
	original, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadRegisteredDAVSource(dir, optionalPort); err == nil {
		t.Fatal("exposed registration accepted")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	for i, candidate := range [][]byte{append([]byte(nil), original[:len(original)-1]...), bytes.Repeat([]byte(" "), davSourceRegistrationMax+1), append([]byte(`{"version":1,`), original[1:]...)} {
		if err := os.WriteFile(p, candidate, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadRegisteredDAVSource(dir, optionalPort); err == nil {
			t.Fatalf("corrupt registration %d accepted", i)
		}
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	alternate := filepath.Join(dir, "alternate.json")
	if err := os.WriteFile(alternate, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(alternate, p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadRegisteredDAVSource(dir, optionalPort); err == nil {
		t.Fatal("registration symlink accepted")
	}
	if _, err := withOutput(selection, listen); err == nil {
		t.Fatal("existing symlink overwritten")
	}
	if b, err := os.ReadFile(alternate); err != nil || !bytes.Equal(b, original) {
		t.Fatal("existing symlink target changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".files-dav-source-") {
			t.Fatalf("registration leaked staging file: %s", e.Name())
		}
	}
	if requests.Load() != 0 {
		t.Fatal("offline registration contacted source")
	}
}

func TestDAVRegistrationRequiresExplicitPrivateLANAndPersistsScope(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "upstream.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	selected := "https://192.168.12.36:443/archive/"
	management := "127.0.0.1:16666"
	try := func(endpoint string, enabled bool) error {
		args := []string{"--data=" + dir, "--listen=" + management, "--collection=" + endpoint, "--ca=" + ca}
		if enabled {
			args = append(args, "--private-lan")
		}
		var ignored bytes.Buffer
		return runDAVSourceRegister(args, &ignored)
	}
	for _, bad := range []struct {
		endpoint string
		enable   bool
	}{
		{selected, false},
		{"https://127.0.0.1:18443/archive/", true},
		{"https://169.254.169.254:18443/archive/", true},
		{"https://192.168.12.36:16666/archive/", true},
		{"https://8.8.8.8:18443/archive/", true},
		{"https://[::ffff:192.168.12.36]:18443/archive/", true},
		{"https://nas.test:18443/archive/", true},
		{"http://192.168.12.36:18443/archive/", true},
	} {
		if e := try(bad.endpoint, bad.enable); e == nil {
			t.Fatalf("unsafe endpoint accepted: %s", bad.endpoint)
		}
	}
	if e := try(selected, true); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(dir, davSourceRegistrationFile))
	if e != nil || !bytes.Contains(raw, []byte(`"private_lan":true`)) {
		t.Fatal("explicit network scope not stored", e)
	}
	got, root, private, _, e := loadRegisteredDAVSelection(dir, "16666")
	if e != nil || got != selected || !private || !bytes.Equal(root.Raw, upstream.Certificate().Raw) {
		t.Fatal("registered address or CA scope lost during readback", e)
	}
	original := filepath.Join(dir, davSourceRegistrationFile)
	if e := os.Link(original, filepath.Join(dir, "registration-alias")); e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, e := loadRegisteredDAVSelection(dir, "16666"); e == nil {
		t.Fatal("hard-linked remote source registration was admitted")
	}
}

func TestDAVRegistrationPinsDNSCertificateNameToPrivateAddress(t *testing.T) {
	upstream := httptest.NewTLSServer(http.NotFoundHandler())
	defer upstream.Close()
	dir := filepath.Join(t.TempDir(), "private")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	ca := filepath.Join(dir, "source.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600); e != nil {
		t.Fatal(e)
	}
	const url = "https://nas.private.test:443/archives/"
	base := []string{"--data=" + dir, "--listen=127.0.0.1:16666", "--collection=" + url, "--ca=" + ca}
	for _, extras := range [][]string{{}, {"--private-lan"}, {"--private-ip=192.168.12.36"}, {"--private-lan", "--private-ip=169.254.169.254"}} {
		if e := runDAVSourceRegister(append(append([]string{}, base...), extras...), &bytes.Buffer{}); e == nil {
			t.Fatalf("missing or unsafe named peer allowed: %v", extras)
		}
	}
	args := append(base, "--private-lan", "--private-ip=192.168.12.36")
	if binary := os.Getenv("HAPPY_DAV_FILES_WITNESS_BINARY"); binary != "" {
		out, e := exec.CommandContext(t.Context(), binary, append([]string{davSourceRegisterCommand}, args...)...).CombinedOutput()
		if e != nil || string(out) != "dav-source registered; native restart required\n" {
			t.Fatalf("native app did not register the bound peer: %v / %s", e, out)
		}
	} else if e := runDAVSourceRegister(args, &bytes.Buffer{}); e != nil {
		t.Fatalf("a recognized DNS certificate name with a fixed private IP should register: %v", e)
	}
	raw, e := os.ReadFile(filepath.Join(dir, davSourceRegistrationFile))
	if e != nil || !bytes.Contains(raw, []byte(`"private_ip":"192.168.12.36"`)) || !bytes.Contains(raw, []byte(url)) {
		t.Fatal("the approved name/IP pair did not survive registration", e)
	}
}
