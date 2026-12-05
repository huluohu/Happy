package core

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDAVCredentialsRequireSeparatePrivateInputAndPinnedCA(t *testing.T) {
	source := httptest.NewTLSServer(http.NotFoundHandler())
	defer source.Close()
	root := t.TempDir()
	data, private := filepath.Join(root, "data"), filepath.Join(root, "private")
	for _, dir := range []string{data, private} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	endpoint := source.URL + "/archive/"
	ca := source.Certificate()
	type config map[string]string
	cfg := config{"endpoint": endpoint, "caSHA256": fmt.Sprintf("%x", sha256.Sum256(ca.Raw)), "username": "dav-reader", "password": "synthetic password"}
	raw, _ := json.Marshal(cfg)
	good := filepath.Join(private, "auth.json")
	inData := filepath.Join(data, "auth.json")
	exposed := filepath.Join(private, "exposed.json")
	for _, spec := range []struct {
		path string
		mode os.FileMode
	}{{good, 0600}, {inData, 0600}, {exposed, 0644}} {
		if e := os.WriteFile(spec.path, raw, spec.mode); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := LoadDAVSourceCredentials(good, data, endpoint, ca); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{inData, exposed} {
		if _, e := LoadDAVSourceCredentials(bad, data, endpoint, ca); e == nil {
			t.Fatalf("accepted unsafe input %s", filepath.Base(bad))
		}
	}
	if _, e := LoadDAVSourceCredentials(good, data, source.URL+"/other/", ca); e == nil {
		t.Fatal("accepted a different endpoint")
	}
	cfg["caSHA256"] = fmt.Sprintf("%064x", 3)
	bad, _ := json.Marshal(cfg)
	if e := os.WriteFile(good, bad, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadDAVSourceCredentials(good, data, endpoint, ca); e == nil {
		t.Fatal("different pinned root accepted")
	}
	if e := os.WriteFile(good, append([]byte(`{"password":"replaced",`), raw[1:]...), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadDAVSourceCredentials(good, data, endpoint, ca); e == nil {
		t.Fatal("duplicate password accepted")
	}
}

func TestNativeDAVCredentialDirectoryUsesOnlyExactSelectedSlot(t *testing.T) {
	provider := httptest.NewTLSServer(http.NotFoundHandler())
	defer provider.Close()
	base := t.TempDir()
	data, private := filepath.Join(base, "data"), filepath.Join(base, "secrets")
	for _, path := range []string{data, private} {
		if e := os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
	}
	reg, e := OpenNativeDAVRegistry(data, "16666")
	if e != nil {
		t.Fatal(e)
	}
	a, e := reg.Prepare("https://localhost:19345/shared/", provider.Certificate(), false)
	if e != nil {
		t.Fatal(e)
	}
	b, e := reg.Prepare("https://localhost:19346/shared/", provider.Certificate(), false)
	if e != nil {
		t.Fatal(e)
	}
	dir, e := OpenNativeDAVCredentialDirectory(private, data)
	if e != nil {
		t.Fatal(e)
	}
	if absent, e := dir.Load(a); e != nil || absent != nil {
		t.Fatal("absent selected slot was not explicitly anonymous", absent, e)
	}
	var target string
	for _, selected := range []NativeDAVSelection{a, b} {
		id, e := reg.SourceID(selected)
		if e != nil {
			t.Fatal(e)
		}
		file := filepath.Join(private, id+".json")
		if selected.Collection == b.Collection {
			target = file
		}
		raw, _ := json.Marshal(map[string]string{"endpoint": a.Collection, "caSHA256": fmt.Sprintf("%x", sha256.Sum256(a.CA)), "username": "source-a", "password": "fixture source a password"})
		if e := os.WriteFile(file, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if match, e := dir.Load(a); e != nil || match == nil {
		t.Fatal("valid A slot", e)
	}
	if mismatch, e := dir.Load(b); e == nil || mismatch != nil {
		t.Fatal("B accepted A credential or treated malformed slot as anonymous", e)
	}
	if e := os.Remove(target); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(private, "nonexistent"), target); e != nil {
		t.Fatal(e)
	}
	if mismatch, e := dir.Load(b); e == nil || mismatch != nil {
		t.Fatal("symlink silently went anonymous", e)
	}
	inside := filepath.Join(data, "nested")
	if e := os.Mkdir(inside, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := OpenNativeDAVCredentialDirectory(inside, data); e == nil {
		t.Fatal("secret directory inside backup was admitted")
	}
}
