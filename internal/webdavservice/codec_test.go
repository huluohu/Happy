package webdavservice

import (
	"context"
	"strings"
	"testing"
)

func TestOpenRejectsAmbiguousManifest(t *testing.T) {
	cases := map[string]func(string) string{
		"case-alias":      func(s string) string { return strings.Replace(s, `"Schema":`, `"schema":`, 1) },
		"duplicate-field": func(s string) string { return strings.Replace(s, `"Schema":1,`, `"Schema":1,"Schema":1,`, 1) },
		"duplicate-limit": func(s string) string {
			return strings.Replace(s, `"MaxEntries":64`, `"MaxEntries":64,"MaxEntries":64`, 1)
		},
		"trailing-document": func(s string) string { return s + ` {}` },
		"unknown-key":       func(s string) string { return strings.Replace(s, `"Schema":1,`, `"Schema":1,"Unknown":0,`, 1) },
		"missing-key":       func(s string) string { return strings.Replace(s, `"Schema":1,`, "", 1) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _, _, parent := fixture(t)
			r := svc.cfg.Resources.(*PrivateResources)
			raw, e := r.root.ReadFile("manifest.json")
			if e != nil {
				t.Fatal(e)
			}
			if e = r.root.WriteFile("manifest.json", []byte(change(string(raw))), 0600); e != nil {
				t.Fatal(e)
			}
			svc.Close(context.Background())
			r.Close()
			reopened, e := OpenPrivate(parent, "dav-test")
			if e == nil {
				reopened.Close()
				t.Fatal("ambiguous private manifest accepted")
			}
		})
	}
}
func TestOpenRejectsDuplicateScope(t *testing.T) {
	svc, c, b, parent := fixture(t)
	s, body, _ := req(t, c, b, "alice", "PUT", "/dav/a", "retained", nil)
	want(t, s, 201, body)
	r := svc.cfg.Resources.(*PrivateResources)
	raw, e := r.root.ReadFile("manifest.json")
	if e != nil {
		t.Fatal(e)
	}
	var key, gen string
	for k, v := range r.manifest.Scopes {
		key = k
		gen = v
	}
	entry := `"` + key + `":"` + gen + `"`
	raw = []byte(strings.Replace(string(raw), entry, entry+","+entry, 1))
	if e = r.root.WriteFile("manifest.json", raw, 0600); e != nil {
		t.Fatal(e)
	}
	svc.Close(context.Background())
	r.Close()
	reopened, e := OpenPrivate(parent, "dav-test")
	if e == nil {
		reopened.Close()
		t.Fatal("duplicate Scopes key accepted")
	}
}
