package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBaiduNativeProfilePrivateBoundaries(t *testing.T) {
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	mkdir := func(name string) string {
		p := filepath.Join(root, name)
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
		return p
	}
	data, priv, journal := mkdir("data"), mkdir("private"), mkdir("journal")
	profile, key := filepath.Join(priv, "profile.json"), filepath.Join(priv, "secret")
	const fake = "synthetic-operator-secret"
	write := func(path string, b []byte) {
		t.Helper()
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	doc := map[string]any{"version": 1, "clientId": "testApp", "clientSecretFile": key, "folder": "/approved", "callback": "http://127.0.0.1:39589/baidu/callback"}
	restore := func() {
		b, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		write(profile, b)
	}
	write(key, []byte(fake+"\n"))
	restore()
	p, e := LoadBaiduNativeProfile(profile, data)
	if e != nil || p.Secret != fake || p.UploadJournal != "" {
		t.Fatal("read-only profile was not admitted", e)
	}
	if strings.Contains(fmt.Sprintf("%v %#v", p, p), fake) {
		t.Fatal("unredacted profile")
	}
	doc["uploadJournalDirectory"] = journal
	restore()
	if _, e := LoadBaiduNativeProfile(profile, data); e == nil {
		t.Fatal("unbound journal profile was admitted")
	}
	doc["uploadJournalIdentity"] = strings.Repeat("a", 64)
	restore()
	if _, e := LoadBaiduNativeProfile(profile, data); e == nil {
		t.Fatal("legacy write profile missing original directory binding was admitted")
	}
	doc["uploadJournalFingerprint"] = strings.Repeat("b", 64)
	restore()
	if out, e := LoadBaiduNativeProfile(profile, data); e != nil || out.UploadJournal != journal {
		t.Fatal("private journal refused", e)
	}
	delete(doc, "uploadJournalDirectory")
	delete(doc, "uploadJournalIdentity")
	delete(doc, "uploadJournalFingerprint")
	for field, bad := range map[string]any{"callback": "https://outside.invalid/baidu/callback", "folder": "/", "clientId": "bad id", "version": 2, "clientSecretFile": profile, "uploadJournalDirectory": root, "accessToken": "never-place-a-token-here"} {
		original, had := doc[field]
		doc[field] = bad
		restore()
		if _, e := LoadBaiduNativeProfile(profile, data); e == nil || strings.Contains(e.Error(), fake) {
			t.Fatal("accepted invalid profile field", field, e)
		}
		if had {
			doc[field] = original
		} else {
			delete(doc, field)
		}
	}
	restore()
	if e = os.Chmod(key, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadBaiduNativeProfile(profile, data); e == nil {
		t.Fatal("world-readable credential accepted")
	}
	if e = os.Chmod(key, 0600); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(priv, "secret-link")
	if e = os.Symlink(key, alias); e != nil {
		t.Fatal(e)
	}
	doc["clientSecretFile"] = alias
	restore()
	if _, e := LoadBaiduNativeProfile(profile, data); e == nil {
		t.Fatal("symlink credential accepted")
	}
	inside := filepath.Join(data, "secret")
	write(inside, []byte(fake))
	doc["clientSecretFile"] = inside
	restore()
	if _, e := LoadBaiduNativeProfile(profile, data); e == nil {
		t.Fatal("credential inside backup admitted")
	}
	doc["clientSecretFile"] = key
	restore()
	raw, e := os.ReadFile(profile)
	if e != nil {
		t.Fatal(e)
	}
	write(filepath.Join(data, "profile.json"), raw)
	if _, e := LoadBaiduNativeProfile(filepath.Join(data, "profile.json"), data); e == nil {
		t.Fatal("profile inside backup admitted")
	}
}
